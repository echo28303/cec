//! Inactive original-pair publication authority. All mutations share Store.write
//! and its synchronous WAL batch; a permission precheck is never a commit permit.
#[path = "../../../crates/cec-core/src/pndr_send_protection.rs"]
pub mod send_wire;
#[path = "../../../crates/cec-core/src/pndr_publication.rs"]
pub mod wire;
use super::super::{Error, Result, metric};
use super::admission::Association;
use super::journal::{self as j, Capability12};
use super::{Store, durability};
use rocksdb::WriteBatch;
use std::collections::{BTreeMap, BTreeSet};
use wire::{Capacity, Id, Pair, Record, Statement};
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
/// Replicate authentic terminal DATA; never signs a new decision.
pub const RETAIN_TERMINAL: u8 = 10;
/// S17 exact-byte escape, ordered with publication and writer FENCE.
pub const ESCAPE: u8 = 11;
pub const GET_ESCAPE: u8 = 12;
pub const GET_ESCAPE_FOR: u8 = 13;
/// Read-only current WRITER check, without historical DATA authorization.
/// Success is an observation at this store point, never a mutation permit.
pub const CURRENT_WRITER_AUTHORITY: u8 = 14;
/// Bounded historical DATA reads from one freshly audited, locked store point.
pub const GET_BATCH: u8 = 15;
pub const GET_BATCH_MAX_COUNT: usize = 8;
pub const HEADER: usize = 416;
pub const MAX_BODY: usize = 32768;
pub const MAX_WIRE: usize = wire::S28Local::MAX_BODY_BYTES + HEADER + 4;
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
// Lexically owned by publication_audit only. Nothing is stored on Store or
// survives a write. Bound metadata by the authenticated physical-object quota,
// never retain a second copy of ciphertext bytes.
#[derive(Default)]
struct HistoricalClosureAudit<'a> {
    protections: Option<super::admission::HistoricalProtectionAudit>,
    associations: BTreeSet<[u8; 140]>,
    checked: Option<(
        &'a super::AuditedAssociations,
        &'a super::admission::HistoricalProtectionAudit,
    )>,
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
            {
                // Advisory prechecks share one owned read point. Release the
                // lock before connecting/waiting; PREPARE still repeats all
                // authorization and currentness checks after the pause.
                let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
                let (pair, domain) = self.publication_context()?;
                self.publication_check_candidate(&pair, domain, s, &self.publication_state()?)?;
                if domain == 0 {
                    if peer.is_some() {
                        return Err(Error::Invalid);
                    }
                } else {
                    checked(peer.ok_or(Error::Invalid)?.matches(s, wire::PREPARED_A))?;
                }
                self.publication_validate_closure(s, domain, true)?;
            }
            let id = checked(s.identity())?;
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
    max_body: usize,
}
impl<'a> Cursor<'a> {
    fn new(b: &'a [u8]) -> Self {
        // A structural allocation ceiling only. Profile authority is checked
        // by the enclosing exact-capacity parser and original enrollment.
        Self {
            b,
            p: 0,
            max_body: wire::S28Local::MAX_BODY_BYTES,
        }
    }
    fn with_capacity(b: &'a [u8], capacity: Capacity) -> Self {
        Self {
            b,
            p: 0,
            max_body: capacity.max_body(),
        }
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
        if n > self.max_body {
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
#[derive(Clone)]
struct PublicationScope {
    arrangement: Option<Id>,
    pair: Pair,
    domain: usize,
    initial: State,
}
impl PublicationScope {
    fn row(&self, tag: u8, id: Option<&Id>) -> Vec<u8> {
        if let Some(arrangement) = self.arrangement {
            let mut out = vec![tag, 3];
            out.extend(arrangement);
            if let Some(id) = id {
                out.extend(id);
            }
            out
        } else if let Some(id) = id {
            key(tag, id)
        } else {
            vec![tag, 1]
        }
    }
    fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        blob(&mut out, &checked(self.pair.encode())?);
        out.push(self.domain as u8);
        out.extend(self.initial.encode());
        Ok(out)
    }
    fn parse(arrangement: Id, raw: &[u8], capacity: Capacity) -> Result<Self> {
        let mut c = Cursor::new(raw);
        let pair = checked(Pair::parse_for_capacity(c.blob()?, capacity))?;
        let domain = c.byte()? as usize;
        let initial = State::parse(c.take(208)?)?;
        c.end()?;
        if domain > 1
            || initial.cut != checked(pair.identity())?
            || initial.revision != 0
            || initial.pending != ZERO
            || initial.publication != ZERO
            || initial.grant != ZERO
        {
            return Err(Error::IntegrityFailure);
        }
        Ok(Self {
            arrangement: Some(arrangement),
            pair,
            domain,
            initial,
        })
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
    /// Conservative reply budget before a caller batches known statements.
    pub fn maximum_encoded_len(statement: &Statement) -> Result<usize> {
        Ok(checked(statement.encode())?.len() + 5 + 5 * (4 + RECORD_LEN))
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut v = Vec::new();
        blob(&mut v, &checked(self.statement.encode())?);
        v.push(self.records.len() as u8);
        for r in &self.records {
            blob(&mut v, r.bytes())
        }
        if v.len() > self.statement.capacity.max_body() {
            return Err(Error::Invalid);
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8], pair: &Pair) -> Result<Self> {
        if raw.len() > pair.capacity.max_body() {
            return Err(Error::Invalid);
        }
        let mut c = Cursor::with_capacity(raw, pair.capacity);
        let statement = checked(Statement::parse_for_capacity(c.blob()?, pair.capacity))?;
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
    /// The authenticated original pair selects this unsigned transport envelope.
    /// Snapshot and record signatures retain their exact existing byte formats.
    pub fn encode(&self, pair: &Pair) -> Result<Vec<u8>> {
        let count = self.records.len();
        if count > pair.capacity.max_transactions() * 3 {
            return Err(Error::Invalid);
        }
        let pair_id = checked(pair.identity())?;
        if self
            .records
            .iter()
            .any(|record| record.fields().pair != pair_id)
        {
            return Err(Error::Invalid);
        }
        let maximum = pair.capacity.max_body();
        let mut v = Vec::new();
        blob(&mut v, &self.snapshot);
        v.extend(
            u16::try_from(count)
                .map_err(|_| Error::Invalid)?
                .to_be_bytes(),
        );
        for r in &self.records {
            blob(&mut v, r.bytes())
        }
        if v.len() > maximum {
            return Err(Error::Invalid);
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8], pair: &Pair) -> Result<Self> {
        let maximum = pair.capacity.max_body();
        if raw.len() > maximum {
            return Err(Error::Invalid);
        }
        let mut c = Cursor::with_capacity(raw, pair.capacity);
        let snapshot = c.blob()?.to_vec();
        let n = usize::from(u16::from_be_bytes(
            c.take(2)?.try_into().map_err(|_| Error::Invalid)?,
        ));
        if n > pair.capacity.max_transactions() * 3 {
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
    /// Profile authority comes from original enrollment configuration, whose
    /// digest is also bound by the signed journal capabilities.
    pub fn publication_capacity(&self) -> Result<Capacity> {
        let e = self.enrollment12()?;
        let capacity = self.config.capacity;
        if self.fc()?.policy.capacity != capacity
            || e.lane.config
                != capacity.config_binding(e.namespace, e.account, e.policy, e.lane.lane)
        {
            return Err(Error::Denied);
        }
        Ok(capacity)
    }
    pub(super) fn publication_enrolled(&self) -> Result<bool> {
        Ok(
            self.publication_original_enrolled()?
                || self.migration_publication_context()?.is_some(),
        )
    }
    pub(super) fn publication_original_enrolled(&self) -> Result<bool> {
        Ok(self.read(MARKER, 512)?.is_some())
    }
    fn publication_original_context(&self) -> Result<(Pair, usize)> {
        let raw = self.required(MARKER, 512)?;
        let mut r = Cursor::new(&raw);
        let pair = checked(Pair::parse_for_capacity(
            r.blob()?,
            self.publication_capacity()?,
        ))?;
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
    fn publication_scope(&self) -> Result<PublicationScope> {
        if let Some(context) = self.migration_publication_context()? {
            let e = self.enrollment12()?;
            let d = context
                .pair
                .domains
                .get(context.domain)
                .ok_or(Error::IntegrityFailure)?;
            if d.service != *e.pin.service()
                || d.key != *e.pin.public_key()
                || d.enrollment != e.identity(&self.metrics)
                || context.pair.capacity != self.publication_capacity()?
                || context.anchor == ZERO
            {
                return Err(Error::Denied);
            }
            // Current-format enrollment may follow a genuinely published
            // original bootstrap. Generation zero must keep that exact P3
            // namespace, including later uncertainty, instead of hiding its
            // durable history behind an empty migration namespace. The first
            // actual replacement still selects its own independent namespace.
            if context.arrangement_generation == 0 {
                if !self.publication_original_enrolled()? {
                    let mut rows = self.db.raw_iterator();
                    rows.seek(b"t\x01");
                    let history_present =
                        rows.valid() && rows.key().is_some_and(|k| k.starts_with(b"t\x01"));
                    rows.status().map_err(|_| Error::IntegrityFailure)?;
                    if history_present || self.read(STATE, 208)?.is_some() {
                        return Err(Error::IntegrityFailure);
                    }
                } else {
                    let (pair, domain) = self.publication_original_context()?;
                    let scope = PublicationScope {
                        initial: State::initial(&pair, &e)?,
                        pair,
                        domain,
                        arrangement: None,
                    };
                    let state = self.publication_state_in(&scope)?;
                    let prefix = scope.row(b't', None);
                    let mut rows = self.db.raw_iterator();
                    rows.seek(&prefix);
                    let history_present =
                        rows.valid() && rows.key().is_some_and(|key| key.starts_with(&prefix));
                    rows.status().map_err(|_| Error::IntegrityFailure)?;
                    let nonempty = history_present
                        || state.revision != 0
                        || state.pending != ZERO
                        || state.publication != ZERO
                        || state.head != ZERO;
                    if nonempty {
                        if scope.pair != context.pair || scope.domain != context.domain {
                            return Err(Error::IntegrityFailure);
                        }
                        let floor = context.floors[domain];
                        if floor.revision == 0
                            || floor.cut == ZERO
                            || state.revision < floor.revision
                            || (state.revision == floor.revision && state.cut != floor.cut)
                        {
                            return Err(Error::IntegrityFailure);
                        }
                        let retained =
                            self.publication_record_in(&floor.cut, &scope.pair, &scope)?;
                        let fields = retained.fields();
                        if fields.domain as usize != domain || fields.revision != floor.revision {
                            return Err(Error::IntegrityFailure);
                        }
                        let enrolled = self.publication_statement_in(&context.anchor, &scope)?;
                        if enrolled.pair != checked(scope.pair.identity())?
                            || enrolled.native.head != context.head
                        {
                            return Err(Error::IntegrityFailure);
                        }
                        return Ok(scope);
                    }
                }
            }
            let initial = State {
                generation: context.generation,
                session: context.session,
                head: context.head,
                publication: ZERO,
                revision: 0,
                cut: checked(context.pair.identity())?,
                pending: ZERO,
                grant: ZERO,
            };
            let scope = PublicationScope {
                arrangement: Some(context.arrangement),
                pair: context.pair,
                domain: context.domain,
                initial,
            };
            if let Some(raw) = self.read(&scope.row(b'v', None), 1024)? {
                let retained = PublicationScope::parse(
                    context.arrangement,
                    &raw,
                    self.publication_capacity()?,
                )?;
                if retained.encode()? != scope.encode()? {
                    return Err(Error::IntegrityFailure);
                }
            }
            return Ok(scope);
        }
        let (pair, domain) = self.publication_original_context()?;
        Ok(PublicationScope {
            initial: State::initial(&pair, &self.enrollment12()?)?,
            pair,
            domain,
            arrangement: None,
        })
    }
    fn publication_context(&self) -> Result<(Pair, usize)> {
        let scope = self.publication_scope()?;
        Ok((scope.pair, scope.domain))
    }
    pub fn publication_active_pair(&self) -> Result<Pair> {
        Ok(self.publication_scope()?.pair)
    }
    pub fn publication_anchor(&self) -> Result<Option<Id>> {
        Ok(self.migration_publication_context()?.map(|c| c.anchor))
    }
    fn publication_row_key(&self, tag: u8, id: &Id) -> Result<Vec<u8>> {
        Ok(self.publication_scope()?.row(tag, Some(id)))
    }
    fn publication_state_in(&self, scope: &PublicationScope) -> Result<State> {
        match self.read(&scope.row(b'w', None), 208)? {
            Some(raw) => State::parse(&raw),
            None if scope.arrangement.is_some() => Ok(scope.initial.clone()),
            None => Err(Error::IntegrityFailure),
        }
    }
    fn publication_state(&self) -> Result<State> {
        self.publication_state_in(&self.publication_scope()?)
    }
    pub(super) fn publication_registry_key(&self) -> Result<Vec<u8>> {
        Ok(self.publication_scope()?.row(b'g', None))
    }
    pub(super) fn publication_check_original_writer(&self, cap: &Capability12) -> Result<()> {
        let state = State::parse(&self.required(STATE, 208)?)?;
        let c = cap.fields();
        if c.grant != state.grant || c.generation != state.generation || c.session != state.session
        {
            return Err(Error::IntegrityFailure);
        }
        Ok(())
    }
    pub(super) fn publication_funding(&self) -> Result<Funding> {
        match self.read(FUNDING, 32)? {
            Some(v) => Funding::parse(&v),
            None => Ok(Funding::default()),
        }
    }
    fn publication_tx(&self, id: &Id) -> Result<Tx> {
        Tx::parse(&self.required(&self.publication_row_key(b't', id)?, 184)?)
    }
    fn publication_statement(&self, id: &Id) -> Result<Statement> {
        self.publication_statement_in(id, &self.publication_scope()?)
    }
    fn publication_statement_in(&self, id: &Id, scope: &PublicationScope) -> Result<Statement> {
        let raw = self
            .read(
                &scope.row(b'x', Some(id)),
                scope.pair.capacity.max_statement(),
            )?
            .ok_or(Error::MissingObject)?;
        let s = checked(Statement::parse_for_capacity(&raw, scope.pair.capacity))?;
        if checked(s.identity())? != *id {
            return Err(Error::IntegrityFailure);
        }
        Ok(s)
    }
    fn publication_record(&self, id: &Id, pair: &Pair) -> Result<Record> {
        self.publication_record_in(id, pair, &self.publication_scope()?)
    }
    fn publication_record_in(
        &self,
        id: &Id,
        pair: &Pair,
        scope: &PublicationScope,
    ) -> Result<Record> {
        let r = checked(Record::parse(
            &self.required(&scope.row(b'y', Some(id)), RECORD_LEN)?,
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
        match self.publication_auth(cap, &[j::READ, j::WRITER, j::RECOVERY]) {
            Err(Error::Denied | Error::Stale) if self.migration_enabled()? => {
                // A signed historical WRITER may request bounded historical
                // DATA. The operation still checks exact retained bytes under
                // Store.write; this header is never mutation authority.
                let e = self.enrollment12()?;
                let verified = Capability12::parse(cap.bytes(), &e.pin, &self.metrics)?;
                let c = verified.fields();
                if c.right == j::WRITER
                    && c.namespace == e.namespace
                    && c.account == e.account
                    && c.policy == e.policy
                    && c.lane == e.lane.lane
                    && c.config == e.lane.config
                {
                    Ok(())
                } else {
                    Err(Error::Denied)
                }
            }
            out => out,
        }
    }
    pub(super) fn publication_check_writer(&self, cap: &Capability12) -> Result<()> {
        let s = self.publication_state()?;
        let c = cap.fields();
        if c.grant != s.grant || c.generation != s.generation || c.session != s.session {
            return Err(Error::IntegrityFailure);
        }
        Ok(())
    }
    pub(crate) fn publication_writer_authority(&self, cap: &Capability12) -> Result<()> {
        self.publication_capacity()?;
        // Use the same current authorization as new publication mutations;
        // historical signed credentials must not take the DATA retry path.
        self.publication_auth(cap, &[j::WRITER])?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.publication_auth(cap, &[j::WRITER])?;
        self.publication_check_writer(cap)
    }
    /// Owner-local, once, before the first P3 mutation. Only ZERO may bootstrap;
    /// a genuine complete first PUBLISH must establish native authority.
    pub fn enroll_publication(&self, pair: &Pair, domain: u8, initial_head: Id) -> Result<()> {
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            if domain > 1 || initial_head != ZERO || pair.capacity != self.publication_capacity()? {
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
            // Exact historical marker retries above remain DATA. A fresh
            // legacy marker must not bypass any selected S13 epoch, frozen
            // predecessor, or durable drain intent under this same lock.
            self.migration_check_original_write()?;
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
    fn publication_write(&self, mut b: WriteBatch) -> Result<()> {
        if self.publication_original_enrolled()? || self.migration_publication_context()?.is_some()
        {
            let scope = self.publication_scope()?;
            if scope.arrangement.is_some() {
                b.put(scope.row(b'v', None), scope.encode()?);
            }
        }
        self.db
            .write_opt(b, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        self.metrics.add(metric::SYNC_BATCH, 1);
        self.barrier()
    }
    fn publication_save_record(&self, b: &mut WriteBatch, r: &Record) -> Result<()> {
        let k = self.publication_row_key(b'y', &r.identity())?;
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
        if s.capacity != pair.capacity
            || pair.capacity != self.publication_capacity()?
            || s.pair != checked(pair.identity())?
        {
            return Err(Error::Denied);
        }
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
        self.publication_validate_closure_checked(&s.closure[domain], current, None)
    }
    fn publication_validate_closure_checked(
        &self,
        closure: &wire::Closure,
        current: bool,
        checked: Option<(
            &super::AuditedAssociations,
            &super::admission::HistoricalProtectionAudit,
        )>,
    ) -> Result<(u64, u64)> {
        let e = self.enrollment12()?;
        let mut members: BTreeMap<&[u8], usize> = BTreeMap::new();
        let mut total = 0u64;
        for (index, raw) in closure.members.iter().enumerate() {
            let a = Association::from_wire(raw)?;
            if let Some((associations, _)) = checked {
                let (receipt, length) = associations.get(&a.object).ok_or(Error::Denied)?;
                if Association::from_receipt(receipt) != a || length != a.length as usize {
                    return Err(Error::Denied);
                }
            } else {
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
            }
            total = total
                .checked_add(u64::from(a.length))
                .ok_or(Error::Invalid)?;
            // Preserve position()'s first match, including duplicate DATA.
            members.entry(raw.as_slice()).or_insert(index);
        }
        let mut covered = BTreeSet::new();
        let mut encoded = Vec::with_capacity(wire::MEMBER_BYTES);
        let check = |protection: &super::admission::Protected| {
            let f = protection.fields();
            if f.namespace != e.namespace || f.account != e.account || f.policy != e.policy {
                return Err(Error::Denied);
            }
            for member in &f.members {
                encoded.clear();
                member.encode(&mut encoded);
                let index = members.get(encoded.as_slice()).ok_or(Error::Denied)?;
                covered.insert(*index);
            }
            Ok(())
        };
        if let Some((_, audit)) = checked {
            if !current {
                return Err(Error::Invalid);
            }
            self.with_audited_current_protections(audit, &closure.sets, check)?;
        } else {
            self.with_retained_protections(&closure.sets, current, check)?;
        }
        if covered.len() != closure.members.len() {
            return Err(Error::Denied);
        }
        Ok((closure.members.len() as u64, total))
    }
    fn publication_validate_historical_closure(
        &self,
        closure: &wire::Closure,
        audit: &mut HistoricalClosureAudit<'_>,
    ) -> Result<(u64, u64)> {
        let e = self.enrollment12()?;
        let mut members: BTreeMap<&[u8], usize> = BTreeMap::new();
        let mut total = 0u64;
        for (index, raw) in closure.members.iter().enumerate() {
            let association = Association::from_wire(raw)?;
            if let Some((checked, _)) = audit.checked {
                let (receipt, length) = checked.get(&association.object).ok_or(Error::Denied)?;
                if Association::from_receipt(receipt) != association
                    || length != association.length as usize
                {
                    return Err(Error::Denied);
                }
            } else if !audit.associations.contains(raw) {
                // Keep the original missing-object class and validation order.
                if self
                    .read(
                        &super::key(b'O', &[&e.namespace, &association.object]),
                        super::super::protocol::MAX_OBJECT,
                    )?
                    .is_none()
                {
                    return Err(Error::Denied);
                }
                let (receipt, bytes) = self.association(&association.object)?;
                if Association::from_receipt(&receipt) != association
                    || bytes.len() != association.length as usize
                {
                    return Err(Error::Denied);
                }
                if audit.associations.len() >= self.config.limits.objects as usize {
                    return Err(Error::IntegrityFailure);
                }
                audit.associations.insert(*raw);
            }
            total = total
                .checked_add(u64::from(association.length))
                .ok_or(Error::Invalid)?;
            // Full canonical associations, never object identities alone.
            members.entry(raw.as_slice()).or_insert(index);
        }
        let mut covered = BTreeSet::new();
        let mut encoded = Vec::with_capacity(wire::MEMBER_BYTES);
        if !closure.sets.is_empty() {
            let protections = if let Some((_, ledger)) = audit.checked {
                ledger
            } else {
                // Standalone historical validation still reconstructs a fresh
                // view after object checks; no live caller uses checked reuse.
                if audit.protections.is_none() {
                    audit.protections = Some(self.historical_protection_audit()?);
                }
                audit.protections.as_ref().ok_or(Error::IntegrityFailure)?
            };
            protections.visit(&closure.sets, |protection| {
                let fields = protection.fields();
                if fields.namespace != e.namespace
                    || fields.account != e.account
                    || fields.policy != e.policy
                {
                    return Err(Error::Denied);
                }
                for member in &fields.members {
                    encoded.clear();
                    member.encode(&mut encoded);
                    let index = members.get(encoded.as_slice()).ok_or(Error::Denied)?;
                    covered.insert(*index);
                }
                Ok(())
            })?;
        }
        if covered.len() != closure.members.len() {
            return Err(Error::Denied);
        }
        Ok((closure.members.len() as u64, total))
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
        if s.capacity != self.publication_capacity()? {
            return Err(Error::Denied);
        }
        let encoded = checked(s.encode())?;
        if self
            .read(&self.publication_row_key(b'i', &s.request)?, 32)?
            .is_some()
        {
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
        if f.transactions > self.publication_capacity()?.max_transactions() as u64 {
            return Err(Error::Busy);
        }
        self.publication_fund_batch(b, f)?;
        b.put(self.publication_row_key(b'x', &id)?, encoded);
        b.put(self.publication_row_key(b'i', &s.request)?, id);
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
        if s.capacity != pair.capacity
            || s.pair != checked(pair.identity())?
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
    /// Retained signed responses are historical DATA, even after selection.
    /// This path cannot create a record, debit, head change or writer permit.
    fn publication_historical_retry(
        &self,
        cap: &Capability12,
        id: Id,
        candidate: Option<&Statement>,
        index: usize,
        peers: &[(usize, Id)],
        phase: Option<u8>,
    ) -> Result<Option<Record>> {
        if !self.migration_enabled()? {
            return Ok(None);
        }
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        let active = self.publication_scope()?;
        for scope in self.publication_retained_scopes()? {
            if scope.arrangement == active.arrangement {
                continue;
            }
            let Some(raw) = self.read(&scope.row(b't', Some(&id)), 184)? else {
                continue;
            };
            let stored = self.publication_statement_in(&id, &scope)?;
            if candidate.is_some_and(|s| s != &stored) {
                return Err(Error::ImmutableConflict);
            }
            let e = self.enrollment12()?;
            let verified = Capability12::parse(cap.bytes(), &e.pin, &self.metrics)?;
            let c = verified.fields();
            if c.namespace != e.namespace
                || c.account != e.account
                || c.policy != e.policy
                || c.lane != e.lane.lane
                || c.config != e.lane.config
            {
                return Err(Error::Denied);
            }
            if c.right == j::RECOVERY {
                self.authorize12(cap)?;
            } else if c.right != j::WRITER
                || stored.kind == wire::FENCE
                || c.generation != stored.generation
                || c.session != stored.session
            {
                return Err(Error::Denied);
            }
            if matches!((index, scope.domain), (2 | 4, 1) | (3, 0)) {
                return Err(Error::Denied);
            }
            if phase == Some(wire::ABORT) && c.right != j::RECOVERY {
                return Err(Error::Denied);
            }
            let tx = Tx::parse(&raw)?;
            let index = if index == usize::MAX {
                if (scope.domain == 0 && !peers.is_empty())
                    || (scope.domain == 1 && peers.is_empty())
                {
                    return Err(Error::ImmutableConflict);
                }
                scope.domain
            } else {
                index
            };
            if tx.records[index] == ZERO
                || peers
                    .iter()
                    .any(|(i, expected)| tx.records[*i] != *expected)
            {
                return Err(Error::ImmutableConflict);
            }
            let record = self.publication_record_in(&tx.records[index], &scope.pair, &scope)?;
            if phase.is_some_and(|phase| record.fields().phase != phase) {
                return Err(Error::ImmutableConflict);
            }
            self.audit_inner()?;
            return Ok(Some(record));
        }
        Ok(None)
    }
    pub fn publication_prepare(
        &self,
        cap: &Capability12,
        s: &Statement,
        peer: Option<&Record>,
    ) -> Result<Record> {
        let id = checked(s.identity())?;
        let peers = peer.map(|r| vec![(0, r.identity())]).unwrap_or_default();
        if let Some(record) =
            self.publication_historical_retry(cap, id, Some(s), usize::MAX, &peers, None)?
        {
            return Ok(record);
        }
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
            if let Some(raw) = self.read(&self.publication_row_key(b't', &id)?, 184)? {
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
            self.check_host_admission_disk()?;
            self.migration_check_write()?;
            if self.migration_enabled()? {
                self.publication_require_complete_history()?;
            }
            let mut state = self.publication_state()?;
            if self.publication_scope()?.arrangement.is_some()
                && state.publication == ZERO
                && s.kind != wire::FENCE
            {
                return Err(Error::Denied);
            }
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
            b.put(self.publication_row_key(b't', &id)?, tx.encode());
            b.put(self.publication_scope()?.row(b'w', None), state.encode());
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
        // An optional genuine B preparation is retained DATA on ABORT. Its
        // presence and exact identity are part of the immutable request too;
        // historical retries must not add, remove or replace that predecessor.
        let peers = vec![(1, peer.map_or(ZERO, Record::identity))];
        if let Some(record) = self.publication_historical_retry(
            cap,
            id,
            None,
            2,
            &peers,
            Some(if commit { wire::COMMIT } else { wire::ABORT }),
        )? {
            return Ok(record);
        }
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
                    && tx.records[1] == peer.map_or(ZERO, Record::identity)
                    && (!commit || peer.map(Record::identity) == Some(r.fields().peer_record))
                {
                    Ok(r)
                } else {
                    Err(Error::ImmutableConflict)
                };
            }
            let authenticated_peer = peer
                .map(|p| checked(Record::parse(p.bytes(), &pair)))
                .transpose()?;
            if let Some(p) = &authenticated_peer {
                checked(p.matches(&s, wire::PREPARED_B))?;
                if p.fields().peer_record != tx.records[0] {
                    return Err(Error::Denied);
                }
            }
            self.migration_check_write()?;
            let mut state = self.publication_state()?;
            if state.pending != id || tx.records[0] == ZERO {
                return Err(Error::ImmutableConflict);
            }
            let mut b = WriteBatch::default();
            if let Some(p) = &authenticated_peer {
                if tx.records[1] != ZERO && tx.records[1] != p.identity() {
                    return Err(Error::ImmutableConflict);
                }
                self.publication_save_record(&mut b, p)?;
                tx.records[1] = p.identity();
            } else if tx.records[1] != ZERO {
                return Err(Error::ImmutableConflict);
            }
            let peer_id = if commit {
                authenticated_peer
                    .as_ref()
                    .ok_or(Error::Invalid)?
                    .identity()
            } else {
                // ABORT always links A PREPARED, whether B has prepared or not.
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
            b.put(self.publication_row_key(b't', &id)?, tx.encode());
            b.put(self.publication_scope()?.row(b'w', None), state.encode());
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
        if let Some(record) = self.publication_historical_retry(
            cap,
            checked(s.identity())?,
            Some(s),
            3,
            &[(0, prepare.identity()), (2, decision.identity())],
            None,
        )? {
            return Ok(record);
        }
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
            let mut tx = if let Some(raw) = self.read(&self.publication_row_key(b't', &id)?, 184)? {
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
            self.migration_check_write()?;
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
            b.put(self.publication_row_key(b't', &id)?, tx.encode());
            b.put(self.publication_scope()?.row(b'w', None), state.encode());
            self.publication_write(b)?;
            self.audit_inner()?;
            Ok(r)
        })())
    }
    pub fn publication_settle(&self, cap: &Capability12, id: Id, peer: &Record) -> Result<Record> {
        if let Some(record) =
            self.publication_historical_retry(cap, id, None, 4, &[(3, peer.identity())], None)?
        {
            return Ok(record);
        }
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
            self.migration_check_write()?;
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
            b.put(self.publication_row_key(b't', &id)?, tx.encode());
            b.put(self.publication_scope()?.row(b'w', None), state.encode());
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
        b.put(self.publication_registry_key()?, cap.bytes());
        Ok(())
    }
    fn publication_ready(&self, state: &State, domain: usize) -> Result<bool> {
        self.publication_ready_checked(state, domain, None)
    }
    fn publication_ready_checked(
        &self,
        state: &State,
        domain: usize,
        checked: Option<(
            &super::AuditedAssociations,
            &super::admission::HistoricalProtectionAudit,
        )>,
    ) -> Result<bool> {
        if self
            .migration_publication_context()?
            .is_some_and(|context| !context.ready)
        {
            return Ok(false);
        }
        match self.migration_check_write() {
            Err(Error::Stale | Error::Busy) => return Ok(false),
            Err(error) => return Err(error),
            Ok(()) => (),
        }
        if state.pending != ZERO || state.publication == ZERO {
            return Ok(false);
        }
        let s = self.publication_statement(&state.publication)?;
        match self.publication_validate_closure_checked(&s.closure[domain], true, checked) {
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
        self.guarded(self.audit_inner_with(|_, associations, ledger| {
            self.publication_auth(cap, &[j::READ, j::RECOVERY, j::WRITER])?;
            // A durable migration tombstone is an authenticated stale epoch,
            // distinct from ordinary expired protection's guarded snapshot.
            // Historical GET continues to return the retained signed DATA.
            match self.migration_check_write() {
                Err(Error::Stale) => return Err(Error::Stale),
                Err(Error::Busy) | Ok(()) => (),
                Err(error) => return Err(error),
            }
            let (pair, domain) = self.publication_context()?;
            let state = self.publication_state()?;
            let records = if (floor_revision, floor_cut) == (state.revision, state.cut) {
                // The complete audit above already authenticated this exact
                // tip, including the pair-identity cut at revision zero.
                Vec::new()
            } else {
                let mut records = self.publication_local_records(&pair, domain)?;
                let floor = if floor_revision > state.revision {
                    None
                } else if floor_revision == 0 {
                    Some(checked(pair.identity())?)
                } else {
                    Some(
                        records
                            .iter()
                            .find(|r| r.fields().revision == floor_revision)
                            .ok_or(Error::IntegrityFailure)?
                            .identity(),
                    )
                };
                if floor != Some(floor_cut) {
                    if self.publication_historical_cursor(&pair, floor_revision, floor_cut)? {
                        return Err(Error::Stale);
                    }
                    return Err(Error::ImmutableConflict);
                }
                records.retain(|r| r.fields().revision > floor_revision);
                records
            };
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
                ready: self.publication_ready_checked(
                    &state,
                    domain,
                    ledger.map(|ledger| (associations, ledger)),
                )?,
                domain: domain as u8,
            })?;
            Ok(Observation { snapshot, records })
        }))
    }
    /// Caller holds Store.write after authentication and the complete audit.
    /// A cursor from a genuinely retained different pair is a stale epoch, not
    /// a fork of the active pair. Never infer history from an unknown cut, and
    /// never suppress a failed scope/state/record integrity check.
    fn publication_historical_cursor(
        &self,
        current: &Pair,
        revision: u64,
        cut: Id,
    ) -> Result<bool> {
        if self.migration_publication_context()?.is_none() {
            return Ok(false);
        }
        let current = checked(current.identity())?;
        for scope in self.publication_retained_scopes()? {
            let historical = checked(scope.pair.identity())?;
            // Original legacy and S13 genesis row scopes can share one Pair.
            // Their records cannot reclassify a malformed current-pair cursor.
            if historical == current || revision > self.publication_state_in(&scope)?.revision {
                continue;
            }
            if revision == 0 {
                if cut == historical {
                    return Ok(true);
                }
            } else if self
                .publication_local_records_in(&scope.pair, scope.domain, &scope)?
                .iter()
                .any(|record| record.fields().revision == revision && record.identity() == cut)
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub fn publication_get(&self, cap: &Capability12, id: Id) -> Result<Transaction> {
        self.publication_get_batch(cap, &[id])?
            .pop()
            .flatten()
            .ok_or(Error::MissingObject)
    }
    pub fn publication_get_batch(
        &self,
        cap: &Capability12,
        ids: &[Id],
    ) -> Result<Vec<Option<Transaction>>> {
        get_batch_body(ids)?;
        self.publication_auth(cap, &[j::READ, j::RECOVERY, j::WRITER])?;
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            self.publication_auth(cap, &[j::READ, j::RECOVERY, j::WRITER])?;
            let mut scopes = self.publication_retained_scopes()?;
            let active = self.publication_scope()?;
            if !scopes
                .iter()
                .any(|scope| scope.arrangement == active.arrangement)
            {
                scopes.push(active);
            }
            let mut out = Vec::with_capacity(ids.len());
            let mut length = 1;
            for id in ids {
                let mut found = None;
                for scope in &scopes {
                    let Some(raw) = self.read(&scope.row(b't', Some(id)), 184)? else {
                        continue;
                    };
                    let tx = Tx::parse(&raw)?;
                    let statement = self.publication_statement_in(id, scope)?;
                    let mut records = Vec::new();
                    for record in tx.records {
                        if record != ZERO {
                            records.push(self.publication_record_in(
                                &record,
                                &scope.pair,
                                scope,
                            )?);
                        }
                    }
                    found = Some(Transaction { statement, records });
                    break;
                }
                length += 36
                    + found
                        .as_ref()
                        .map(Transaction::encode)
                        .transpose()?
                        .map_or(0, |v| v.len());
                if length > self.publication_capacity()?.max_body() {
                    return Err(Error::Invalid);
                }
                // Absence is DATA at this read point only. Every integrity,
                // authorization or storage error still fails the whole batch.
                out.push(found);
            }
            Ok(out)
        })())
    }
    pub(super) fn authorize_inventory_publication(&self, cap: &Capability12) -> Result<()> {
        self.publication_auth(cap, &[j::READ, j::RECOVERY, j::WRITER])
    }
    // Exact historical DATA from the same locked, freshly audited inventory.
    // No decision or writer mutation can run inside this scope.
    pub(super) fn inventory_publications(
        &self,
        pair: Id,
        emit: &impl Fn(u8, &[u8]) -> Result<()>,
    ) -> Result<u32> {
        let mut scopes = self.publication_retained_scopes()?;
        let active = self.publication_scope()?;
        if !scopes
            .iter()
            .any(|scope| scope.arrangement == active.arrangement)
        {
            scopes.push(active);
        }
        let mut matched = false;
        let mut seen = BTreeSet::new();
        for scope in scopes {
            if checked(scope.pair.identity())? != pair {
                continue;
            }
            matched = true;
            let prefix = scope.row(b't', None);
            let mut rows = self.db.raw_iterator();
            rows.seek(&prefix);
            while rows.valid() && rows.key().is_some_and(|key| key.starts_with(&prefix)) {
                let key = rows.key().ok_or(Error::IntegrityFailure)?;
                let id: Id = key
                    .get(prefix.len()..)
                    .ok_or(Error::IntegrityFailure)?
                    .try_into()
                    .map_err(|_| Error::IntegrityFailure)?;
                // Match GET's retained-scope precedence for the same exact ID.
                if seen.insert(id) {
                    if seen.len() > self.publication_capacity()?.max_transactions() {
                        return Err(Error::IntegrityFailure);
                    }
                    let tx = Tx::parse(rows.value().ok_or(Error::IntegrityFailure)?)?;
                    let statement = self.publication_statement_in(&id, &scope)?;
                    let records = tx
                        .records
                        .into_iter()
                        .filter(|id| *id != ZERO)
                        .map(|id| self.publication_record_in(&id, &scope.pair, &scope))
                        .collect::<Result<Vec<_>>>()?;
                    let bytes = Transaction { statement, records }.encode()?;
                    if bytes.len() > self.publication_capacity()?.max_body() {
                        return Err(Error::Invalid);
                    }
                    emit(super::super::protocol::INVENTORY_TRANSACTION, &bytes)?;
                }
                rows.next();
            }
            rows.status().map_err(|_| Error::IntegrityFailure)?;
        }
        if !matched {
            return Err(Error::Denied);
        }
        Ok(seen.len() as u32)
    }
    pub fn publication_current(&self, cap: &Capability12) -> Result<Transaction> {
        self.publication_auth(cap, &[j::READ, j::RECOVERY, j::WRITER])?;
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            self.publication_auth(cap, &[j::READ, j::RECOVERY, j::WRITER])?;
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
            self.publication_auth(cap, &[j::RECOVERY])?;
            let (pair, domain) = self.publication_context()?;
            let state = self.publication_state()?;
            self.migration_check_write()?;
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
                &self.required(&self.publication_registry_key()?, j::CAP_LEN12)?,
                &self.signer.pin,
                &self.metrics,
            )
        })())
    }
    fn publication_local_records(&self, pair: &Pair, domain: usize) -> Result<Vec<Record>> {
        self.publication_local_records_in(pair, domain, &self.publication_scope()?)
    }
    fn publication_local_records_in(
        &self,
        pair: &Pair,
        domain: usize,
        scope: &PublicationScope,
    ) -> Result<Vec<Record>> {
        let prefix = scope.row(b'y', None);
        let mut it = self.db.raw_iterator();
        it.seek(&prefix);
        let mut rows = Vec::new();
        let mut seen = 0;
        while it.valid() && it.key().is_some_and(|k| k.starts_with(&prefix)) {
            seen += 1;
            if seen > self.publication_capacity()?.max_transactions() * 5 {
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
        // An unreadable or inconsistent original configuration cannot select
        // either the larger parser or a fallback profile for persisted rows.
        let Ok(capacity) = self.publication_capacity() else {
            return false;
        };
        let maximum = capacity.max_statement();
        (k.len() >= 34
            && k[1] == 3
            && match k[0] {
                b'v' => k.len() == 34 && v.len() <= 1024,
                b'w' => k.len() == 34 && v.len() == 208,
                b'g' => k.len() == 34 && v.len() == j::CAP_LEN12,
                b'x' => k.len() == 66 && v.len() <= maximum,
                b'y' => k.len() == 66 && v.len() == RECORD_LEN,
                b'z' => k.len() == 66 && v.len() == send_wire::RECORD_LEN,
                b'd' => k.len() == 66 && v.len() <= capacity.max_transactions() * 32,
                b't' => k.len() == 66 && v.len() == 184,
                b'i' => k.len() == 66 && v.len() == 32,
                _ => false,
            })
            || (k == MARKER && v.len() <= 512)
            || (k == STATE && v.len() == 208)
            || (k == FUNDING && v.len() == 32)
            || (k.len() == 34
                && match k[0] {
                    b'x' => v.len() <= maximum,
                    b'y' => v.len() == RECORD_LEN,
                    b'z' => v.len() == send_wire::RECORD_LEN,
                    b'd' => v.len() <= capacity.max_transactions() * 32,
                    b't' => v.len() == 184,
                    b'i' => v.len() == 32,
                    _ => false,
                })
    }
    pub(super) fn publication_audit(
        &self,
        ledger: Option<&super::admission::HistoricalProtectionAudit>,
        associations: &super::AuditedAssociations,
        rows: &super::AuditedRows,
    ) -> Result<()> {
        if !self.publication_enrolled()? {
            return if rows.publication.is_empty() {
                Ok(())
            } else {
                Err(Error::IntegrityFailure)
            };
        }
        let mut expected_keys = BTreeSet::new();
        if self.read(FUNDING, 32)?.is_some() {
            expected_keys.insert(FUNDING.to_vec());
        }
        let mut funding = Funding::default();
        let mut closure_audit = HistoricalClosureAudit {
            checked: Some((associations, ledger.ok_or(Error::IntegrityFailure)?)),
            ..HistoricalClosureAudit::default()
        };
        for scope in self.publication_retained_scopes()? {
            let (f, keys) = self.publication_audit_scope(&scope, &mut closure_audit)?;
            funding.spent = funding
                .spent
                .checked_add(f.spent)
                .ok_or(Error::IntegrityFailure)?;
            funding.members = funding
                .members
                .checked_add(f.members)
                .ok_or(Error::IntegrityFailure)?;
            funding.bytes = funding
                .bytes
                .checked_add(f.bytes)
                .ok_or(Error::IntegrityFailure)?;
            funding.transactions = funding
                .transactions
                .checked_add(f.transactions)
                .ok_or(Error::IntegrityFailure)?;
            expected_keys.extend(keys);
        }
        if funding != self.publication_funding()?
            || funding.transactions > self.publication_capacity()?.max_transactions() as u64
        {
            return Err(Error::IntegrityFailure);
        }
        // The owning full scan already classified every key and length at
        // this same locked DB point. Replaying metadata must not scan O again.
        if rows.publication != expected_keys
            || rows.publication_bytes > self.publication_capacity()?.reserved_metadata()
        {
            return Err(Error::IntegrityFailure);
        }
        Ok(())
    }
    /// Caller holds Store.write. Maintenance authenticates independently and
    /// receives historical DATA only, never a current-writer capability.
    pub(super) fn publication_migration_binding(&self) -> Result<(Id, u64, Id, Id)> {
        let state = self.publication_state()?;
        Ok((state.head, state.generation, state.session, state.pending))
    }
    /// Complete active arrangement transaction history, ordered from its
    /// independently enrolled genesis. Caller holds Store.write.
    pub fn publication_history_data(&self) -> Result<Vec<Transaction>> {
        let scope = self.publication_scope()?;
        let mut rows = Vec::new();
        let prefix = scope.row(b't', None);
        let mut it = self.db.raw_iterator();
        it.seek(&prefix);
        while it.valid() && it.key().is_some_and(|k| k.starts_with(&prefix)) {
            if rows.len() >= self.publication_capacity()?.max_transactions() {
                return Err(Error::IntegrityFailure);
            }
            let k = it.key().ok_or(Error::IntegrityFailure)?;
            let id: Id = k
                .get(prefix.len()..)
                .ok_or(Error::IntegrityFailure)?
                .try_into()
                .map_err(|_| Error::IntegrityFailure)?;
            let tx = Tx::parse(it.value().ok_or(Error::IntegrityFailure)?)?;
            let statement = self.publication_statement_in(&id, &scope)?;
            let mut records = Vec::new();
            for id in tx.records {
                if id != ZERO {
                    records.push(self.publication_record_in(&id, &scope.pair, &scope)?);
                }
            }
            rows.push(Transaction { statement, records });
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        rows.sort_by_key(|tx| tx.records.first().map_or(u64::MAX, |r| r.fields().revision));
        Ok(rows)
    }
    fn publication_require_complete_history(&self) -> Result<()> {
        let scope = self.publication_scope()?;
        let rows = self.publication_history_data()?;
        let mut domains: [Vec<Record>; 2] = [Vec::new(), Vec::new()];
        for tx in rows {
            if !tx
                .records
                .iter()
                .any(|r| matches!(r.fields().phase, wire::SETTLED_COMMIT | wire::SETTLED_ABORT))
            {
                return Err(Error::Busy);
            }
            for record in tx.records {
                domains[record.fields().domain as usize].push(record);
            }
        }
        for records in &mut domains {
            records.sort_by_key(|r| r.fields().revision);
            let mut revision = 0u64;
            let mut cut = checked(scope.pair.identity())?;
            for record in records {
                if revision.checked_add(1) != Some(record.fields().revision)
                    || record.fields().previous != cut
                {
                    return Err(Error::IntegrityFailure);
                }
                revision = record.fields().revision;
                cut = record.identity();
            }
        }
        Ok(())
    }
    /// Audited projection for the explicit local terminal-retention action.
    /// RECOVERY authenticates the original arrangement; this has no wire opcode
    /// and performs no signing or logical write. All original state fields,
    /// funding counters and protected-object counts are included under one lock.
    pub fn publication_terminal_retention_projection(&self, cap: &Capability12) -> Result<Vec<u8>> {
        self.publication_auth(cap, &[j::RECOVERY])?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            let counts = self.audit_inner()?;
            self.publication_auth(cap, &[j::RECOVERY])?;
            if !self.publication_original_enrolled()?
                || self.publication_scope()?.arrangement.is_some()
            {
                return Err(Error::Denied);
            }
            let state = self.publication_state()?;
            if state.pending != ZERO {
                return Err(Error::Busy);
            }
            let mut raw = self.publication_funding()?.encode();
            raw.extend(state.encode());
            raw.extend(counts.objects.to_be_bytes());
            raw.extend(counts.bytes.to_be_bytes());
            Ok(raw)
        })())
    }

    /// Carry A's authentic settlement to B before another operation starts.
    /// Exact retries remain available after FREEZE; new retained records obey
    /// the barrier. No signing, head change, hold release, grant, debit or authority follows.
    pub fn publication_retain_terminal(
        &self,
        cap: &Capability12,
        terminal: &Transaction,
    ) -> Result<()> {
        self.publication_auth(cap, &[j::WRITER, j::RECOVERY])?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            self.publication_auth(cap, &[j::WRITER, j::RECOVERY])?;
            let scope = self.publication_scope()?;
            let id = checked(terminal.statement.identity())?;
            if terminal.statement.pair != checked(scope.pair.identity())? {
                return Err(Error::Denied);
            }
            let stored = self.publication_statement(&id)?;
            if checked(stored.encode())? != checked(terminal.statement.encode())? {
                return Err(Error::ImmutableConflict);
            }
            let mut tx = self.publication_tx(&id)?;
            let mut positions = [ZERO; 5];
            for raw in &terminal.records {
                let r = checked(Record::parse(raw.bytes(), &scope.pair))?;
                checked(r.matches(&terminal.statement, r.fields().phase))?;
                let i = match r.fields().phase {
                    wire::PREPARED_A => 0,
                    wire::PREPARED_B => 1,
                    wire::COMMIT | wire::ABORT => 2,
                    wire::RESOLVED_COMMIT | wire::RESOLVED_ABORT => 3,
                    wire::SETTLED_COMMIT | wire::SETTLED_ABORT => 4,
                    _ => return Err(Error::Denied),
                };
                if positions[i] != ZERO {
                    return Err(Error::Invalid);
                }
                positions[i] = r.identity();
            }
            if positions[4] == ZERO || positions[..4] != tx.records[..4] {
                return Err(Error::Denied);
            }
            if tx.records[4] != ZERO {
                return if tx.records[4] == positions[4] {
                    Ok(())
                } else {
                    Err(Error::ImmutableConflict)
                };
            }
            self.migration_check_write()?;
            if scope.domain != 1 || tx.records[3] == ZERO {
                return Err(Error::Denied);
            }
            let settled = terminal
                .records
                .iter()
                .find(|r| r.identity() == positions[4])
                .ok_or(Error::Invalid)?;
            let decision = self.publication_record(&tx.records[2], &scope.pair)?;
            checked(settled.matches(
                &stored,
                if decision.fields().phase == wire::COMMIT {
                    wire::SETTLED_COMMIT
                } else {
                    wire::SETTLED_ABORT
                },
            ))?;
            if settled.fields().peer_record != tx.records[3]
                || settled.fields().previous != tx.records[2]
                || decision.fields().revision.checked_add(1) != Some(settled.fields().revision)
            {
                return Err(Error::Denied);
            }
            let mut batch = WriteBatch::default();
            self.publication_save_record(&mut batch, settled)?;
            tx.records[4] = settled.identity();
            batch.put(self.publication_row_key(b't', &id)?, tx.encode());
            self.publication_write(batch)?;
            self.audit_inner()?;
            Ok(())
        })())
    }
    fn publication_retained_scopes(&self) -> Result<Vec<PublicationScope>> {
        let mut scopes = Vec::new();
        if self.publication_original_enrolled()? {
            let (pair, domain) = self.publication_original_context()?;
            scopes.push(PublicationScope {
                initial: State::initial(&pair, &self.enrollment12()?)?,
                pair,
                domain,
                arrangement: None,
            });
        }
        let mut it = self.db.raw_iterator();
        it.seek(b"v\x03");
        while it.valid() && it.key().is_some_and(|k| k.starts_with(b"v\x03")) {
            if scopes.len() >= 3 {
                return Err(Error::IntegrityFailure);
            }
            let k = it.key().ok_or(Error::IntegrityFailure)?;
            let arrangement: Id = k
                .get(2..)
                .ok_or(Error::IntegrityFailure)?
                .try_into()
                .map_err(|_| Error::IntegrityFailure)?;
            let scope = PublicationScope::parse(
                arrangement,
                it.value().ok_or(Error::IntegrityFailure)?,
                self.publication_capacity()?,
            )?;
            let context = self.migration_publication_context_for(arrangement)?;
            let e = self.enrollment12()?;
            let d = &scope.pair.domains[scope.domain];
            if context.arrangement != arrangement
                || context.pair != scope.pair
                || context.domain != scope.domain
                || context.head != scope.initial.head
                || context.generation != scope.initial.generation
                || context.session != scope.initial.session
                || d.service != *e.pin.service()
                || d.key != *e.pin.public_key()
                || d.enrollment != e.identity(&self.metrics)
                || scope.pair.capacity != self.publication_capacity()?
            {
                return Err(Error::IntegrityFailure);
            }
            scopes.push(scope);
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        Ok(scopes)
    }
    fn publication_audit_scope(
        &self,
        scope: &PublicationScope,
        closure_audit: &mut HistoricalClosureAudit<'_>,
    ) -> Result<(Funding, BTreeSet<Vec<u8>>)> {
        let pair = &scope.pair;
        let domain = scope.domain;
        let mut state = scope.initial.clone();
        let mut transactions = BTreeMap::new();
        let mut local_records = Vec::new();
        let mut expected_keys = BTreeSet::new();
        if scope.arrangement.is_none() {
            expected_keys.insert(MARKER.to_vec());
            expected_keys.insert(STATE.to_vec());
        } else if self.read(&scope.row(b'v', None), 1024)?.is_some() {
            expected_keys.insert(scope.row(b'v', None));
            expected_keys.insert(scope.row(b'w', None));
        }
        if scope.arrangement.is_some() && self.read(&scope.row(b'g', None), j::CAP_LEN12)?.is_some()
        {
            expected_keys.insert(scope.row(b'g', None));
        }
        let mut funding = Funding::default();
        let mut it = self.db.raw_iterator();
        let prefix = scope.row(b't', None);
        it.seek(&prefix);
        while it.valid() && it.key().is_some_and(|k| k.starts_with(&prefix)) {
            if transactions.len() >= self.publication_capacity()?.max_transactions() {
                return Err(Error::IntegrityFailure);
            }
            let k = it.key().ok_or(Error::IntegrityFailure)?;
            let id: Id = k
                .get(prefix.len()..)
                .ok_or(Error::IntegrityFailure)?
                .try_into()
                .map_err(|_| Error::IntegrityFailure)?;
            let tx = Tx::parse(it.value().ok_or(Error::IntegrityFailure)?)?;
            let s = self.publication_statement_in(&id, scope)?;
            if s.pair != checked(pair.identity())?
                || self.required(&scope.row(b'i', Some(&s.request)), 32)? != id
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
                self.publication_validate_historical_closure(&s.closure[domain], closure_audit)?;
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
                expected_keys.insert(scope.row(prefix, Some(&id)));
            }
            expected_keys.insert(scope.row(b'i', Some(&s.request)));
            let phases = [wire::PREPARED_A, wire::PREPARED_B, 0, 0, 0];
            // These exact rows are authenticated once in this immutable audit.
            // Reuse their records for chain checks and local replay below;
            // publication_audit still compares all physical and expected keys.
            let mut records: [Option<Record>; 5] = std::array::from_fn(|_| None);
            for (index, id) in tx.records.iter().enumerate() {
                if *id == ZERO {
                    continue;
                }
                let r = self.publication_record_in(id, pair, scope)?;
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
                expected_keys.insert(scope.row(b'y', Some(id)));
                records[index] = Some(r);
            }
            for (index, previous) in [(1, 0), (3, 2), (4, 3)] {
                if let Some(r) = &records[index] {
                    if r.fields().peer_record != tx.records[previous] {
                        return Err(Error::IntegrityFailure);
                    }
                }
            }
            if let Some(r) = &records[2] {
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
                if let (Some(a), Some(b)) = (&records[old], &records[new]) {
                    if b.fields().previous != a.identity()
                        || a.fields().revision.checked_add(1) != Some(b.fields().revision)
                    {
                        return Err(Error::IntegrityFailure);
                    }
                }
            }
            local_records.extend(
                records
                    .into_iter()
                    .flatten()
                    .filter(|record| record.fields().domain as usize == domain),
            );
            transactions.insert(id, (s, tx));
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        local_records.sort_by_key(|record| record.fields().revision);
        for r in local_records {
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
        if state != self.publication_state_in(scope)? {
            return Err(Error::IntegrityFailure);
        }
        if state.grant != ZERO {
            let cap = Capability12::parse(
                &self.required(&scope.row(b'g', None), j::CAP_LEN12)?,
                &self.signer.pin,
                &self.metrics,
            )?;
            let c = cap.fields();
            if c.grant != state.grant
                || c.generation != state.generation
                || c.session != state.session
            {
                return Err(Error::IntegrityFailure);
            }
        } else if !transactions.is_empty() && state.publication != ZERO {
            return Err(Error::IntegrityFailure);
        }
        let escape_prefix = scope.row(b'z', None);
        let mut escaped = self.db.raw_iterator();
        escaped.seek(&escape_prefix);
        let mut escape_count = 0usize;
        let mut escape_indices: BTreeMap<Vec<u8>, BTreeSet<Id>> = BTreeMap::new();
        while escaped.valid()
            && escaped
                .key()
                .is_some_and(|key| key.starts_with(&escape_prefix))
        {
            escape_count += 1;
            if escape_count > self.publication_capacity()?.max_transactions() {
                return Err(Error::IntegrityFailure);
            }
            let key = escaped.key().ok_or(Error::IntegrityFailure)?;
            let raw = escaped.value().ok_or(Error::IntegrityFailure)?;
            let intent = send_wire::EscapeIntent::parse(
                raw.get(9..9 + send_wire::INTENT_LEN)
                    .ok_or(Error::IntegrityFailure)?,
            )
            .map_err(|_| Error::IntegrityFailure)?;
            let id = intent.identity().map_err(|_| Error::IntegrityFailure)?;
            if key != scope.row(b'z', Some(&id)) || domain != 0 {
                return Err(Error::IntegrityFailure);
            }
            send_wire::EscapeDecision::verify(raw, pair, &intent)
                .map_err(|_| Error::IntegrityFailure)?;
            let native = self.publication_statement_in(&intent.publication, scope)?;
            let (generation, session) = if native.kind == wire::FENCE {
                (
                    native
                        .generation
                        .checked_add(1)
                        .ok_or(Error::IntegrityFailure)?,
                    native.next_session,
                )
            } else {
                (native.generation, native.session)
            };
            if native.native.head != intent.native_head
                || generation != intent.generation
                || session != intent.session
            {
                return Err(Error::IntegrityFailure);
            }
            funding.spent = funding
                .spent
                .checked_add(2)
                .ok_or(Error::IntegrityFailure)?;
            funding.transactions = funding
                .transactions
                .checked_add(1)
                .ok_or(Error::IntegrityFailure)?;
            let mut lookup = intent.command.to_vec();
            lookup.extend(intent.candidate);
            let lookup_key = scope.row(b'd', Some(&send_wire::digest(&lookup)));
            escape_indices.entry(lookup_key).or_default().insert(id);
            expected_keys.insert(key.to_vec());
            escaped.next();
        }
        escaped.status().map_err(|_| Error::IntegrityFailure)?;
        for (key, expected) in escape_indices {
            let raw = self.required(&key, self.publication_capacity()?.max_transactions() * 32)?;
            if raw.is_empty() || raw.len() % 32 != 0 {
                return Err(Error::IntegrityFailure);
            }
            let ids: BTreeSet<Id> = raw
                .chunks_exact(32)
                .map(|v| v.try_into().unwrap())
                .collect();
            if ids != expected || ids.len() * 32 != raw.len() {
                return Err(Error::IntegrityFailure);
            }
            expected_keys.insert(key);
        }
        Ok((funding, expected_keys))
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
    #[cfg(test)]
    pub fn test_corrupt_escape_index(
        &self,
        command: Id,
        candidate: Id,
        corruption: EscapeIndexCorruption,
    ) -> Result<()> {
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.audit_inner()?;
        let mut lookup = command.to_vec();
        lookup.extend(candidate);
        let key = self.publication_row_key(b'd', &send_wire::digest(&lookup))?;
        let existing = self.required(&key, self.publication_capacity()?.max_transactions() * 32)?;
        if existing.is_empty() || existing.len() % 32 != 0 {
            return Err(Error::IntegrityFailure);
        }
        let mut batch = WriteBatch::default();
        match corruption {
            EscapeIndexCorruption::Missing => batch.delete(&key),
            EscapeIndexCorruption::Empty => batch.put(&key, b""),
            EscapeIndexCorruption::Malformed => batch.put(&key, [0u8; 31]),
        }
        self.db
            .write_opt(batch, &durability())
            .map_err(|_| Error::PersistenceUncertain)
    }
}

#[cfg(test)]
#[derive(Clone, Copy)]
pub enum EscapeIndexCorruption {
    Missing,
    Empty,
    Malformed,
}

pub struct Header {
    pub op: u8,
    pub capability: Capability12,
    pub query: Id,
    pub length: usize,
}
impl Header {
    /// Call with capacity derived from the provider's original enrollment before
    /// allocating a body. A request or capability payload cannot select it.
    pub fn parse_for_capacity(
        declared: usize,
        raw: &[u8],
        pin: &super::super::protocol::Pin,
        m: &super::super::Metrics,
        capacity: Capacity,
    ) -> Result<Self> {
        if raw.len() != HEADER
            || &raw[..9] != b"PNDRPUBQ\x01"
            || !(PREPARE..=GET_BATCH).contains(&raw[9])
        {
            return Err(Error::Invalid);
        }
        let length =
            u32::from_be_bytes(raw[412..416].try_into().map_err(|_| Error::Invalid)?) as usize;
        if length > capacity.max_body()
            || (raw[9] == CURRENT_WRITER_AUTHORITY && length != 0)
            || (raw[9] == GET_BATCH
                && (!(33..=1 + 32 * GET_BATCH_MAX_COUNT).contains(&length)
                    || (length - 1) % 32 != 0))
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
pub fn request_for_capacity(
    op: u8,
    cap: &Capability12,
    query: Id,
    body: &[u8],
    capacity: Capacity,
) -> Result<Zeroizing<Vec<u8>>> {
    if !(PREPARE..=GET_BATCH).contains(&op)
        || (op == CURRENT_WRITER_AUTHORITY && !body.is_empty())
        || body.len() > capacity.max_body()
        || HEADER
            .checked_add(body.len())
            .and_then(|n| n.checked_add(4))
            .is_none_or(|n| n > MAX_WIRE)
    {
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
pub fn get_batch_body(ids: &[Id]) -> Result<Vec<u8>> {
    if ids.is_empty()
        || ids.len() > GET_BATCH_MAX_COUNT
        || ids.iter().collect::<BTreeSet<_>>().len() != ids.len()
    {
        return Err(Error::Invalid);
    }
    let mut out = vec![ids.len() as u8];
    for id in ids {
        out.extend(id);
    }
    Ok(out)
}
fn get_batch_ids(body: &[u8]) -> Result<Vec<Id>> {
    let mut cursor = Cursor::new(body);
    let count = cursor.byte()? as usize;
    if !(1..=GET_BATCH_MAX_COUNT).contains(&count) {
        return Err(Error::Invalid);
    }
    let ids = (0..count)
        .map(|_| cursor.id())
        .collect::<Result<Vec<_>>>()?;
    cursor.end()?;
    get_batch_body(&ids)?;
    Ok(ids)
}
pub fn parse_get_batch(raw: &[u8], ids: &[Id], pair: &Pair) -> Result<Vec<Option<Transaction>>> {
    get_batch_body(ids)?;
    if raw.len() > pair.capacity.max_body() {
        return Err(Error::Invalid);
    }
    let mut cursor = Cursor::with_capacity(raw, pair.capacity);
    if cursor.byte()? as usize != ids.len() {
        return Err(Error::Invalid);
    }
    let mut out = Vec::with_capacity(ids.len());
    for id in ids {
        if cursor.id()? != *id {
            return Err(Error::Denied);
        }
        let bytes = cursor.blob()?;
        let transaction = if bytes.is_empty() {
            None
        } else {
            let transaction = Transaction::parse(bytes, pair)?;
            if checked(transaction.statement.identity())? != *id {
                return Err(Error::Denied);
            }
            Some(transaction)
        };
        out.push(transaction);
    }
    cursor.end()?;
    Ok(out)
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
    fn publication_request_pair(&self, op: u8, body: &[u8]) -> Result<Pair> {
        let active = self.publication_scope()?;
        if !self.migration_enabled()? {
            return Ok(active.pair);
        }
        let capacity = self.publication_capacity()?;
        let mut c = Cursor::with_capacity(body, capacity);
        let (statement_pair, id) = match op {
            PREPARE | RESOLVE => (
                Some(checked(Statement::parse_for_capacity(c.blob()?, capacity))?.pair),
                None,
            ),
            COMMIT | ABORT | SETTLE => (None, Some(c.id()?)),
            _ => return Ok(active.pair),
        };
        for scope in self.publication_retained_scopes()? {
            let matches_id = match id {
                Some(id) => self.read(&scope.row(b't', Some(&id)), 184)?.is_some(),
                None => false,
            };
            if statement_pair == Some(checked(scope.pair.identity())?) || matches_id {
                return Ok(scope.pair);
            }
        }
        Ok(active.pair)
    }
    pub fn handle_publication(&self, h: &Header, body: &[u8]) -> Result<Vec<u8>> {
        if body.len() != h.length || body.len() > self.publication_capacity()?.max_body() {
            return Err(Error::Invalid);
        }
        if h.op == CURRENT_WRITER_AUTHORITY {
            if !body.is_empty() {
                return Err(Error::Invalid);
            }
            self.publication_writer_authority(&h.capability)?;
            return Ok(Vec::new());
        }
        self.authorize_publication_header(&h.capability)?;
        let pair = self.publication_request_pair(h.op, body)?;
        let capacity = self.publication_capacity()?;
        let mut r = Cursor::with_capacity(body, capacity);
        let out = match h.op {
            PREPARE => {
                let s = checked(Statement::parse_for_capacity(r.blob()?, capacity))?;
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
                let s = checked(Statement::parse_for_capacity(r.blob()?, capacity))?;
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
                    .encode(&pair)?
            }
            GET => {
                let id = r.id()?;
                r.end()?;
                self.publication_get(&h.capability, id)?.encode()?
            }
            GET_BATCH => {
                let ids = get_batch_ids(body)?;
                let transactions = self.publication_get_batch(&h.capability, &ids)?;
                let mut out = vec![ids.len() as u8];
                for (id, transaction) in ids.iter().zip(transactions) {
                    out.extend(id);
                    let bytes = transaction.as_ref().map(Transaction::encode).transpose()?;
                    blob(&mut out, bytes.as_deref().unwrap_or_default());
                }
                if out.len() > capacity.max_body() {
                    return Err(Error::Invalid);
                }
                out
            }
            CURRENT => {
                r.end()?;
                self.publication_current(&h.capability)?.encode()?
            }
            WRITER => {
                let s = checked(Statement::parse_for_capacity(r.blob()?, capacity))?;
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
            ESCAPE => {
                let intent = send_wire::EscapeIntent::parse(body).map_err(|_| Error::Invalid)?;
                self.publication_escape(&h.capability, &intent)?
            }
            GET_ESCAPE_FOR => {
                let command = r.id()?;
                let candidate = r.id()?;
                r.end()?;
                self.publication_auth(&h.capability, &[j::READ, j::RECOVERY])?;
                let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
                self.audit_inner()?;
                let mut lookup = command.to_vec();
                lookup.extend(candidate);
                let ids = match self.read(
                    &self.publication_row_key(b'd', &send_wire::digest(&lookup))?,
                    self.publication_capacity()?.max_transactions() * 32,
                )? {
                    Some(ids) => ids,
                    // Advisory DATA from this audited store point only. It is
                    // neither a negative escape certificate nor release authority.
                    None => return Ok(vec![0]),
                };
                if ids.is_empty() || ids.len() % 32 != 0 {
                    return Err(Error::IntegrityFailure);
                }
                let mut out = vec![(ids.len() / 32) as u8];
                for id in ids.chunks_exact(32) {
                    let record = self.required(
                        &self.publication_row_key(b'z', &id.try_into().unwrap())?,
                        send_wire::RECORD_LEN,
                    )?;
                    blob(&mut out, &record);
                }
                out
            }
            GET_ESCAPE => {
                let id = r.id()?;
                r.end()?;
                self.publication_auth(&h.capability, &[j::READ, j::RECOVERY])?;
                self.required(&self.publication_row_key(b'z', &id)?, send_wire::RECORD_LEN)?
            }
            RETAIN_TERMINAL => {
                let terminal = Transaction::parse(body, &pair)?;
                self.publication_retain_terminal(&h.capability, &terminal)?;
                Vec::new()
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
pub fn response_body_for_capacity<'a>(
    raw: &'a [u8],
    op: u8,
    query: &Id,
    capacity: Capacity,
) -> Result<&'a [u8]> {
    if raw.len() < 47
        || raw.len() > capacity.max_body() + 47
        || raw.len() > MAX_WIRE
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

impl Store {
    /// A's synchronous escape batch is the authoritative release decision. It
    /// uses the SAME mutation mutex, writer capability, pending flag, native
    /// head and committed publication as PUBLISH/FENCE. No precheck grants it.
    pub fn publication_escape(
        &self,
        cap: &Capability12,
        intent: &send_wire::EscapeIntent,
    ) -> Result<Vec<u8>> {
        self.publication_auth(cap, &[j::WRITER])?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            let (pair, now) = self.audit_inner_with(|_, associations, ledger| {
                self.publication_auth(cap, &[j::WRITER])?;
                self.migration_check_write()?;
                let (pair, domain) = self.publication_context()?;
                let state = self.publication_state()?;
                if domain != 0
                    || state.pending != ZERO
                    || intent.pair != checked(pair.identity())?
                    || state.head != intent.native_head
                    || state.publication != intent.publication
                    || state.generation != intent.generation
                    || state.session != intent.session
                {
                    return Err(Error::ImmutableConflict);
                }
                let now = self.clock.seconds()?;
                if now == 0 || now >= intent.until {
                    return Err(Error::Denied);
                }
                // Reuse only this locked audit's checked physical associations
                // and funded ledger. Latest protection and current expiry are
                // still checked; borrowed views end before any decision write.
                let published = self.publication_statement(&state.publication)?;
                self.publication_validate_closure_checked(
                    &published.closure[domain],
                    true,
                    ledger.map(|ledger| (associations, ledger)),
                )?;
                Ok((pair, now))
            })?;
            let id = intent.identity().map_err(|_| Error::Invalid)?;
            let key = self.publication_row_key(b'z', &id)?;
            if let Some(old) = self.read(&key, send_wire::RECORD_LEN)? {
                send_wire::EscapeDecision::verify(&old, &pair, intent)
                    .map_err(|_| Error::IntegrityFailure)?;
                self.barrier()?;
                return Ok(old);
            }
            let record = self.signer.escape_record(intent, now)?;
            let mut batch = WriteBatch::default();
            let mut funding = self.publication_funding()?;
            funding.spent = funding.spent.checked_add(2).ok_or(Error::Invalid)?;
            funding.transactions = funding.transactions.checked_add(1).ok_or(Error::Invalid)?;
            if funding.transactions > self.publication_capacity()?.max_transactions() as u64 {
                return Err(Error::Busy);
            }
            self.publication_fund_batch(&mut batch, funding)?;
            batch.put(&key, &record);
            let mut lookup = intent.command.to_vec();
            lookup.extend(intent.candidate);
            let lookup_key = self.publication_row_key(b'd', &send_wire::digest(&lookup))?;
            let mut lookup_ids = self
                .read(
                    &lookup_key,
                    self.publication_capacity()?.max_transactions() * 32,
                )?
                .unwrap_or_default();
            if lookup_ids.len() % 32 != 0
                || lookup_ids.len() >= self.publication_capacity()?.max_transactions() * 32
            {
                return Err(Error::Busy);
            }
            lookup_ids.extend(id);
            batch.put(lookup_key, lookup_ids);
            self.publication_write(batch)?;
            if self.required(&key, send_wire::RECORD_LEN)? != record {
                return Err(Error::PersistenceUncertain);
            }
            self.audit_inner()?;
            Ok(record)
        })())
    }
}

#[cfg(test)]
mod observation_capacity_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    // Genuine signatures over synthetic protocol records exercise only the
    // observation transport; this fixture makes no monetary/native claim.
    fn signed_observation(capacity: Capacity, count: usize) -> (Pair, Observation, Id) {
        let keys = [
            SigningKey::from_bytes(&[71; 32]),
            SigningKey::from_bytes(&[72; 32]),
        ];
        let pair = Pair {
            capacity,
            original: [1; 160],
            domains: std::array::from_fn(|domain| wire::Domain {
                service: [2 + domain as u8; 32],
                key: keys[domain].verifying_key().to_bytes(),
                enrollment: [4 + domain as u8; 32],
            }),
        };
        let pair_id = pair.identity().unwrap();
        let mut cut = pair_id;
        let mut records = Vec::new();
        for index in 0..count {
            let phase = [wire::PREPARED_A, wire::COMMIT, wire::SETTLED_COMMIT][index % 3];
            let mut request = [6; 32];
            request[..8].copy_from_slice(&((index / 3) as u64).to_be_bytes());
            let fields = wire::RecordFields {
                pair: pair_id,
                request,
                statement: request,
                revision: index as u64 + 1,
                previous: cut,
                peer_record: if phase == wire::PREPARED_A {
                    [0; 32]
                } else {
                    [7; 32]
                },
                phase,
                domain: 0,
            };
            let mut raw = fields.body().unwrap();
            raw.extend(keys[0].sign(&wire::signature_message(&raw)).to_bytes());
            let record = Record::parse(&raw, &pair).unwrap();
            cut = record.identity();
            records.push(record);
        }
        let challenge = [8; 32];
        let fields = wire::SnapshotFields {
            pair: pair_id,
            challenge,
            generation: 1,
            session: [9; 32],
            head: [10; 32],
            publication: [11; 32],
            revision: count as u64,
            cut,
            pending: [0; 32],
            ready: true,
            domain: 0,
        };
        let mut snapshot = fields.body().unwrap();
        snapshot.extend(keys[0].sign(&wire::signature_message(&snapshot)).to_bytes());
        wire::Snapshot::verify(&snapshot, &pair, challenge, 0).unwrap();
        (pair, Observation { snapshot, records }, challenge)
    }

    #[test]
    fn s28_signed_observation_crosses_43_44_and_u8_boundaries_without_changing_signed_data() {
        for count in [43 * 3, 44 * 3, 256, wire::S28Local::MAX_PUBLICATIONS * 3] {
            let (pair, observation, challenge) = signed_observation(Capacity::S28LocalV1, count);
            assert!(observation.snapshot.starts_with(b"PNDRPUBO\x01"));
            assert_eq!(observation.snapshot.len(), 315);
            let raw = observation.encode(&pair).unwrap();
            assert_eq!(raw.len(), 4 + 315 + 2 + count * (4 + 243));
            if count == 43 * 3 {
                assert!(raw.len() < MAX_BODY);
            }
            if count == 44 * 3 {
                assert!(raw.len() > MAX_BODY);
            }
            assert!(raw.len() <= pair.capacity.max_body());
            let decoded = Observation::parse(&raw, &pair).unwrap();
            assert_eq!(decoded.snapshot, observation.snapshot);
            assert_eq!(decoded.records.len(), count);
            wire::Snapshot::verify(&decoded.snapshot, &pair, challenge, 0).unwrap();
            for (before, after) in observation.records.iter().zip(&decoded.records) {
                assert_eq!(before.bytes(), after.bytes());
            }
            // The displaced S28 u8 envelope is refused, never guessed/converted.
            if count <= u8::MAX as usize {
                let mut old = Vec::new();
                blob(&mut old, &observation.snapshot);
                old.push(count as u8);
                for record in &observation.records {
                    blob(&mut old, record.bytes());
                }
                assert!(Observation::parse(&old, &pair).is_err());
            }
        }
    }

    #[test]
    fn observation_capacity_limits_refuse_truncation_oversize_and_preserve_other_profiles() {
        let (pair, mut observation, _) = signed_observation(Capacity::S28LocalV1, 0);
        observation.snapshot = vec![0; pair.capacity.max_body()];
        assert!(observation.encode(&pair).is_err());
        assert!(Observation::parse(&vec![0; pair.capacity.max_body() + 1], &pair).is_err());
        let (pair, mut observation, _) =
            signed_observation(Capacity::S28LocalV1, wire::S28Local::MAX_PUBLICATIONS * 3);
        let raw = observation.encode(&pair).unwrap();
        let mut excessive = raw.clone();
        excessive[4 + 315..4 + 315 + 2]
            .copy_from_slice(&((wire::S28Local::MAX_PUBLICATIONS * 3 + 1) as u16).to_be_bytes());
        assert!(Observation::parse(&excessive, &pair).is_err());
        observation.records.push(observation.records[0].clone());
        assert!(observation.encode(&pair).is_err());
        let mut truncated = raw.clone();
        truncated.pop();
        assert!(Observation::parse(&truncated, &pair).is_err());
        let mut trailing = raw;
        trailing.push(0);
        assert!(Observation::parse(&trailing, &pair).is_err());
    }
}

#[cfg(test)]
mod historical_audit_tests {
    use super::*;
    use crate::{Metrics, admission as a, catalog as c, metric, protocol as p, store::Limits};
    use std::{os::unix::fs::DirBuilderExt, path::PathBuf, sync::Arc};

    struct FixedClock;
    impl a::Clock for FixedClock {
        fn seconds(&self) -> Result<u64> {
            Ok(100)
        }
    }
    struct Temp(PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn call(
        store: &Store,
        permission: &a::Permission,
        op: u8,
        request: Id,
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
    fn fixture(
        root: &std::path::Path,
        metrics: Arc<Metrics>,
    ) -> Result<(Store, Vec<wire::Closure>, Vec<Vec<u8>>)> {
        let (store, closures, payloads, _, _) = fixture_with_credentials(root, metrics, 17)?;
        Ok((store, closures, payloads))
    }
    fn fixture_with_credentials(
        root: &std::path::Path,
        metrics: Arc<Metrics>,
        seed: u8,
    ) -> Result<(
        Store,
        Vec<wire::Closure>,
        Vec<Vec<u8>>,
        j::Enrollment,
        j::Credentials,
    )> {
        fixture_sized(root, metrics, seed, 3, 64)
    }
    fn fixture_sized(
        root: &std::path::Path,
        metrics: Arc<Metrics>,
        seed: u8,
        object_count: u8,
        object_bytes: usize,
    ) -> Result<(
        Store,
        Vec<wire::Closure>,
        Vec<Vec<u8>>,
        j::Enrollment,
        j::Credentials,
    )> {
        fixture_sized_capacity(
            root,
            metrics,
            seed,
            object_count,
            object_bytes,
            Capacity::S28LocalV1,
        )
    }
    fn fixture_sized_capacity(
        root: &std::path::Path,
        metrics: Arc<Metrics>,
        seed: u8,
        object_count: u8,
        object_bytes: usize,
        capacity: Capacity,
    ) -> Result<(
        Store,
        Vec<wire::Closure>,
        Vec<Vec<u8>>,
        j::Enrollment,
        j::Credentials,
    )> {
        let namespace = [2; 32];
        let policy = match capacity {
            Capacity::S28LocalV1 => a::Policy::s28_local([3; 32], [4; 32], 100)?,
            Capacity::DposI5LocalV1 => a::Policy::dpos_i5_local([3; 32], [4; 32], 100)?,
        };
        let stage = [5; 32];
        let sponsor = [6; 32];
        let fixture_bytes = u64::from(object_count)
            .checked_mul(u64::try_from(object_bytes).map_err(|_| Error::Invalid)?)
            .ok_or(Error::Invalid)?
            .max(64 * 1024 * 1024);
        let fixture_objects = u32::from(object_count).max(16);
        let grants = vec![
            p::Grant {
                capacity,
                namespace,
                id: stage,
                right: 1,
                max_object: wire::S28Local::MAX_OBJECT_BYTES as u32,
                max_bytes: fixture_bytes,
                max_objects: fixture_objects,
                generation: 1,
            },
            p::Grant {
                capacity,
                namespace,
                id: [7; 32],
                right: 2,
                max_object: wire::S28Local::MAX_OBJECT_BYTES as u32,
                max_bytes: fixture_bytes,
                max_objects: fixture_objects,
                generation: 1,
            },
        ];
        let permissions = [
            (1, stage, [0; 32]),
            (2, sponsor, [0; 32]),
            (3, [8; 32], [9; 32]),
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
        let lane_id = [10; 32];
        let lane = j::LaneFields {
            lane: lane_id,
            config: capacity.config_binding(namespace, policy.account, policy.id, lane_id),
            writer_generation: 1,
            writer_session: [11; 32],
            writer_grant: [12; 32],
            read_grant: [13; 32],
            recovery_grant: [14; 32],
        };
        let (funded, enrollment, credentials) = Store::provision_journal_service(
            root,
            [1; 32],
            namespace,
            Limits {
                objects: crate::publication::wire::S28Local::NAMESPACE_OBJECTS,
                bytes: crate::publication::wire::S28Local::NAMESPACE_BYTES,
            },
            grants,
            policy.clone(),
            permissions,
            c::DiscoverFields::new(namespace, [15; 32], [16; 32], 1, 2)?,
            c::reserved_metadata(&policy)?,
            lane,
            Some(&[seed; 32]),
            metrics.clone(),
        )?;
        let store = Store::open_with_clock(root, metrics.clone(), Arc::new(FixedClock))?;
        let reserve = funded
            .permissions
            .iter()
            .find(|p| p.fields().right == 1)
            .ok_or(Error::Invalid)?;
        let protect = funded
            .permissions
            .iter()
            .find(|p| p.fields().right == 2)
            .ok_or(Error::Invalid)?;
        let mut closures = Vec::new();
        let mut members = Vec::new();
        let mut sets = Vec::new();
        let mut payloads = Vec::new();
        for index in 0..object_count {
            let mut payload = vec![index + 21; object_bytes];
            if object_bytes > 64 {
                // Incompressible ciphertext-like DATA keeps the focused read
                // measurement honest; signatures and funded writes are real.
                getrandom::fill(&mut payload).map_err(|_| Error::StorageUnavailable)?;
            }
            let object = [index + 31; 32];
            let request = [index + 41; 32];
            let set = [index + 51; 32];
            let ticket = call(
                &store,
                reserve,
                1,
                request,
                &a::reserve_body(
                    object,
                    payload.len() as u32,
                    p::hash(&payload, &metrics),
                    140,
                ),
            )?;
            let mut materialize = ticket;
            materialize.extend(&payload);
            let receipt = call(&store, reserve, 2, request, &materialize)?;
            let receipt =
                p::Receipt::verify(&receipt, &funded.legacy.pin, &namespace, &object, &metrics)?;
            let member = Association::from_receipt(&receipt);
            call(
                &store,
                protect,
                3,
                set,
                &a::protect_body(policy.max_funded_until, std::slice::from_ref(&member))?,
            )?;
            let mut raw = [0; 140];
            let mut encoded = Vec::new();
            member.encode(&mut encoded);
            raw.copy_from_slice(&encoded);
            members.push(raw);
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&sponsor);
            reference[32..].copy_from_slice(&set);
            sets.push(reference);
            closures.push(wire::Closure {
                root: raw,
                members: members.clone(),
                sets: sets.clone(),
            });
            payloads.push(payload);
        }
        Ok((store, closures, payloads, enrollment, credentials))
    }
    #[test]
    #[ignore = "focused provider read-cost measurement; fresh private fixture only"]
    fn funded_provider_read_cost() -> Result<()> {
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
        let root = Temp(std::env::temp_dir().join(format!(
            "cec-provider-read-cost-{}-{}",
            std::process::id(),
            u64::from_be_bytes(suffix),
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root.0)
            .map_err(|_| Error::StorageUnavailable)?;
        let metrics = Arc::new(Metrics::default());
        // The default remains the original 48 MiB case. This one explicit
        // disposable size represents the observed sender-store scale without
        // reading retained stores or expanding the measured request count.
        let (object_count, object_bytes) = if std::env::var_os("CEC_PROVIDER_LARGE_READ_COST")
            .as_deref()
            == Some(std::ffi::OsStr::new("1"))
        {
            (96, 8 * 1024 * 1024)
        } else {
            (12, 4 * 1024 * 1024)
        };
        let (a, ac, payloads, ae, credentials) = fixture_sized(
            &root.0.join("a"),
            metrics.clone(),
            17,
            object_count,
            object_bytes,
        )?;
        let (b, _, _, be, _) =
            fixture_with_credentials(&root.0.join("b"), Arc::new(Metrics::default()), 18)?;
        let pair = Pair {
            capacity: Capacity::S28LocalV1,
            original: [1; 160],
            domains: [&ae, &be].map(|e| wire::Domain {
                service: *e.pin.service(),
                key: *e.pin.public_key(),
                enrollment: e.identity(&metrics),
            }),
        };
        a.enroll_publication(&pair, 0, ZERO)?;
        b.enroll_publication(&pair, 1, ZERO)?;
        a.audit()?;
        fn rchar() -> u64 {
            std::fs::read_to_string("/proc/self/io")
                .unwrap()
                .lines()
                .find_map(|line| line.strip_prefix("rchar: "))
                .unwrap()
                .parse()
                .unwrap()
        }
        let read = a
            .config
            .grants
            .iter()
            .find(|cap| cap.grant().right == 2)
            .ok_or(Error::Invalid)?;
        let members = ac
            .last()
            .ok_or(Error::Invalid)?
            .members
            .iter()
            .take(12)
            .map(|raw| Association::from_wire(raw))
            .collect::<Result<Vec<_>>>()?;
        for round in 0..3 {
            // Same immutable fixture and exact objects; alternate order to
            // avoid attributing a warm-cache advantage to either read path.
            for width in if round % 2 == 0 { [1, 8] } else { [8, 1] } {
                let before = metrics.snapshot();
                let read_before = rchar();
                let started = std::time::Instant::now();
                for (group, chunk) in members.chunks(width).enumerate() {
                    let requests = chunk
                        .iter()
                        .enumerate()
                        .map(|(index, member)| p::Header {
                            op: 2,
                            capability: read.clone(),
                            request: [100 + (group * width + index) as u8; 32],
                            object: member.object,
                            length: 0,
                        })
                        .collect::<Vec<_>>();
                    let values = if width == 1 {
                        let request = &requests[0];
                        let raw = p::response(2, &request.request, a.get(read, request.object));
                        vec![p::verify_get(
                            &raw,
                            &request.request,
                            &ae.namespace,
                            &request.object,
                            &ae.pin,
                            &metrics,
                        )?]
                    } else {
                        let raw = p::get_batch_response(&requests, a.get_batch(&requests))?;
                        p::verify_get_batch(
                            &raw,
                            &requests.iter().map(|r| r.request).collect::<Vec<_>>(),
                            &ae.namespace,
                            &requests.iter().map(|r| r.object).collect::<Vec<_>>(),
                            &ae.pin,
                            &metrics,
                        )?
                    };
                    for (index, (receipt, bytes)) in values.iter().enumerate() {
                        assert!(Association::from_receipt(receipt) == chunk[index]);
                        assert_eq!(bytes, &payloads[group * width + index]);
                    }
                }
                let observation = a.publication_observe(
                    &credentials.read,
                    [80 + round; 32],
                    0,
                    checked(pair.identity())?,
                )?;
                checked(wire::Snapshot::verify(
                    &observation.snapshot,
                    &pair,
                    [80 + round; 32],
                    0,
                ))?;
                let elapsed = started.elapsed();
                let read_bytes = rchar() - read_before;
                let after = metrics.snapshot();
                eprintln!(
                    "PROVIDER_READ_COST round={round} width={width} objects={} ciphertext_bytes={} gets={} elapsed_ms={} rchar={} readbacks={} hashes={} verifies={} lookups={}",
                    payloads.len(),
                    payloads.iter().map(Vec::len).sum::<usize>(),
                    payloads.len().min(12),
                    elapsed.as_millis(),
                    read_bytes,
                    after[metric::READBACK] - before[metric::READBACK],
                    after[metric::HASH] - before[metric::HASH],
                    after[metric::VERIFY] - before[metric::VERIFY],
                    after[metric::LOOKUP] - before[metric::LOOKUP],
                );
            }
        }
        Ok(())
    }
    #[test]
    #[ignore = "isolated publication certificate/audit cost; fresh private fixture only"]
    fn funded_publication_read_cost() -> Result<()> {
        let started = std::time::Instant::now();
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
        let root = Temp(std::env::temp_dir().join(format!(
            "cec-publication-read-cost-{}-{}",
            std::process::id(),
            u64::from_be_bytes(suffix),
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root.0)
            .map_err(|_| Error::StorageUnavailable)?;
        let metrics = Arc::new(Metrics::default());
        // Change only store size between the two supported measurements.
        // Eight distinct completed certificates and three read rounds stay fixed.
        let (objects, bytes) = if std::env::var_os("CEC_PROVIDER_LARGE_READ_COST").as_deref()
            == Some(std::ffi::OsStr::new("1"))
        {
            (96, 8 * 1024 * 1024)
        } else {
            (12, 4 * 1024 * 1024)
        };
        let (a, ac, payloads, ae, ca) =
            fixture_sized(&root.0.join("a"), metrics.clone(), 17, objects, bytes)?;
        let (b, bc, _, be, cb) =
            fixture_with_credentials(&root.0.join("b"), Arc::new(Metrics::default()), 18)?;
        let pair = Pair {
            capacity: Capacity::S28LocalV1,
            original: [1; 160],
            domains: [&ae, &be].map(|e| wire::Domain {
                service: *e.pin.service(),
                key: *e.pin.public_key(),
                enrollment: e.identity(&metrics),
            }),
        };
        a.enroll_publication(&pair, 0, ZERO)?;
        b.enroll_publication(&pair, 1, ZERO)?;
        let store_ms = started.elapsed().as_millis();
        let mut parent = ZERO;
        let mut expected = Vec::new();
        for ordinal in 0..8u8 {
            // Genuine funded objects and provider signatures. Native bindings
            // are structural DATA: this fixture makes no native payment claim.
            let closure = [ac.last().ok_or(Error::Invalid)?.clone(), bc[2].clone()];
            let statement = Statement {
                capacity: pair.capacity,
                pair: checked(pair.identity())?,
                request: [80 + ordinal; 32],
                kind: wire::PUBLISH,
                generation: ae.lane.writer_generation,
                session: ae.lane.writer_session,
                native: wire::NativeBinding {
                    parent,
                    head: [90 + ordinal; 32],
                    private_manifest: [63; 32],
                    public_record: [64; 32],
                    command: [100 + ordinal; 32],
                    command_kind: 1,
                    archive_digest: [110 + ordinal; 32],
                    archive_length: 64,
                },
                intents: closure.each_ref().map(|c| *c.members.last().unwrap()),
                closure,
                expected: [[0; 112]; 2],
                next_session: ZERO,
                next_grants: [ZERO; 2],
            };
            let id = checked(statement.identity())?;
            let pa = a.publication_prepare(&ca.writer, &statement, None)?;
            let pb = b.publication_prepare(&cb.writer, &statement, Some(&pa))?;
            let decision = a.publication_decide(&ca.writer, id, Some(&pb), true)?;
            let resolved = b.publication_resolve(&cb.recovery, &statement, &pa, &decision)?;
            let settled = a.publication_settle(&ca.recovery, id, &resolved)?;
            checked(wire::Committed::verify(
                &pair,
                statement.clone(),
                [
                    pa.bytes(),
                    pb.bytes(),
                    decision.bytes(),
                    resolved.bytes(),
                    settled.bytes(),
                ],
            ))?;
            parent = statement.native.head;
            expected.push((id, a.publication_get(&ca.read, id)?.encode()?));
        }
        eprintln!(
            "PUBLICATION_COST_SETUP objects={objects} ciphertext_bytes={} certificates=8 store_ms={store_ms} total_setup_ms={}",
            payloads.iter().map(Vec::len).sum::<usize>(),
            started.elapsed().as_millis()
        );
        let rchar = || -> u64 {
            std::fs::read_to_string("/proc/self/io")
                .unwrap()
                .lines()
                .find_map(|line| line.strip_prefix("rchar: "))
                .unwrap()
                .parse()
                .unwrap()
        };
        for round in 0..3 {
            for component in ["certificate_gets", "full_audits", "certificate_batch"] {
                let before = metrics.snapshot();
                let bytes_before = rchar();
                let timer = std::time::Instant::now();
                if component == "certificate_batch" {
                    let ids = expected.iter().map(|(id, _)| *id).collect::<Vec<_>>();
                    let body = get_batch_body(&ids)?;
                    let request =
                        request_for_capacity(GET_BATCH, &ca.read, [123; 32], &body, pair.capacity)?;
                    let header = Header::parse_for_capacity(
                        request.len() - 4,
                        &request[4..4 + HEADER],
                        &a.pin(),
                        &metrics,
                        pair.capacity,
                    )?;
                    let response = a.handle_publication(&header, &body)?;
                    for (transaction, (_, bytes)) in parse_get_batch(&response, &ids, &pair)?
                        .into_iter()
                        .zip(&expected)
                    {
                        assert_eq!(&transaction.ok_or(Error::MissingObject)?.encode()?, bytes);
                    }
                } else {
                    for (id, bytes) in &expected {
                        if component == "certificate_gets" {
                            assert_eq!(&a.publication_get(&ca.read, *id)?.encode()?, bytes);
                        } else {
                            a.audit()?;
                        }
                    }
                }
                let elapsed = timer.elapsed().as_millis();
                let after = metrics.snapshot();
                assert_eq!(
                    after[metric::READBACK] - before[metric::READBACK],
                    objects as u64
                        * if component == "certificate_batch" {
                            1
                        } else {
                            8
                        }
                );
                eprintln!(
                    "PUBLICATION_COMPONENT_COST round={round} component={component} calls=8 elapsed_ms={elapsed} rchar={} readbacks={} hashes={} verifies={} lookups={}",
                    rchar() - bytes_before,
                    after[metric::READBACK] - before[metric::READBACK],
                    after[metric::HASH] - before[metric::HASH],
                    after[metric::VERIFY] - before[metric::VERIFY],
                    after[metric::LOOKUP] - before[metric::LOOKUP]
                );
            }
        }
        Ok(())
    }
    #[test]
    fn publication_audit_reuses_signed_records_but_rechecks_rows_and_replay() -> Result<()> {
        use ed25519_dalek::{Signer, SigningKey};

        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
        let root = Temp(std::env::temp_dir().join(format!(
            "cec-publication-audit-records-{}-{}",
            std::process::id(),
            u64::from_be_bytes(suffix),
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root.0)
            .map_err(|_| Error::StorageUnavailable)?;
        let metrics = Arc::new(Metrics::default());
        let (a, ac, a_payloads, ae, a_credentials) =
            fixture_with_credentials(&root.0.join("a"), metrics.clone(), 17)?;
        let (b, bc, _, be, b_credentials) =
            fixture_with_credentials(&root.0.join("b"), metrics.clone(), 18)?;
        let pair = Pair {
            capacity: Capacity::S28LocalV1,
            original: [1; 160],
            domains: [&ae, &be].map(|e| wire::Domain {
                service: *e.pin.service(),
                key: *e.pin.public_key(),
                enrollment: e.identity(&metrics),
            }),
        };
        a.enroll_publication(&pair, 0, ZERO)?;
        b.enroll_publication(&pair, 1, ZERO)?;
        let pair_id = checked(pair.identity())?;
        let genesis = a.publication_observe(&a_credentials.read, [82; 32], 0, pair_id)?;
        let genesis_snapshot = checked(wire::Snapshot::verify(
            &genesis.snapshot,
            &pair,
            [82; 32],
            0,
        ))?;
        assert!(genesis.records.is_empty());
        assert!(
            genesis_snapshot.fields().revision == 0
                && genesis_snapshot.fields().cut == pair_id
                && !genesis_snapshot.fields().ready
        );
        let closure = [ac[2].clone(), bc[2].clone()];
        let statement = Statement {
            capacity: pair.capacity,
            pair: checked(pair.identity())?,
            request: [61; 32],
            kind: wire::PUBLISH,
            generation: ae.lane.writer_generation,
            session: ae.lane.writer_session,
            native: wire::NativeBinding {
                parent: ZERO,
                head: [62; 32],
                private_manifest: [63; 32],
                public_record: [64; 32],
                command: [65; 32],
                command_kind: 1,
                archive_digest: [66; 32],
                archive_length: 64,
            },
            intents: closure.each_ref().map(|c| *c.members.last().unwrap()),
            closure,
            expected: [[0; 112]; 2],
            next_session: ZERO,
            next_grants: [ZERO; 2],
        };
        let id = checked(statement.identity())?;
        let prepared_a = a.publication_prepare(&a_credentials.writer, &statement, None)?;
        let prepared_b =
            b.publication_prepare(&b_credentials.writer, &statement, Some(&prepared_a))?;
        let decision = a.publication_decide(&a_credentials.writer, id, Some(&prepared_b), true)?;
        let resolved =
            b.publication_resolve(&b_credentials.recovery, &statement, &prepared_a, &decision)?;
        let settled = a.publication_settle(&a_credentials.recovery, id, &resolved)?;
        checked(wire::Committed::verify(
            &pair,
            statement,
            [
                prepared_a.bytes(),
                prepared_b.bytes(),
                decision.bytes(),
                resolved.bytes(),
                settled.bytes(),
            ],
        ))?;

        // The batch retains exact ordered DATA and audits unrequested objects.
        // Only absent transaction rows become None; other errors are fatal.
        let missing = [119; 32];
        let ids = [missing, id];
        let batch_body = get_batch_body(&ids)?;
        let batch_header = Header {
            op: GET_BATCH,
            capability: a_credentials.read.clone(),
            query: [120; 32],
            length: batch_body.len(),
        };
        let before = a.metrics.snapshot();
        let batch_bytes = a.handle_publication(&batch_header, &batch_body)?;
        assert_eq!(
            a.metrics.snapshot()[metric::READBACK] - before[metric::READBACK],
            3
        );
        let batch = parse_get_batch(&batch_bytes, &ids, &pair)?;
        assert!(batch[0].is_none());
        assert_eq!(
            batch[1].as_ref().ok_or(Error::MissingObject)?.encode()?,
            a.publication_get(&a_credentials.read, id)?.encode()?
        );
        assert!(matches!(
            a.publication_get_batch(&b_credentials.read, &ids),
            Err(Error::Denied)
        ));
        for bad in [vec![], vec![id, id], vec![id; GET_BATCH_MAX_COUNT + 1]] {
            assert!(matches!(
                a.publication_get_batch(&a_credentials.read, &bad),
                Err(Error::Invalid)
            ));
        }
        let mut extra = batch_bytes.clone();
        extra.push(0);
        let mut wrong_count = batch_bytes.clone();
        wrong_count[0] = 1;
        let mut wrong_id = batch_bytes.clone();
        wrong_id[1] ^= 1;
        let mut bad_signature = batch_bytes.clone();
        *bad_signature.last_mut().unwrap() ^= 1;
        for bad in [
            &extra[..],
            &wrong_count,
            &wrong_id,
            &bad_signature,
            &batch_bytes[..batch_bytes.len() - 1],
        ] {
            assert!(parse_get_batch(bad, &ids, &pair).is_err());
        }
        assert!(parse_get_batch(&batch_bytes, &[id, missing], &pair).is_err());
        assert!(parse_get_batch(&vec![0; pair.capacity.max_body() + 1], &ids, &pair).is_err());

        let full = a.publication_observe(&a_credentials.read, [83; 32], 0, pair_id)?;
        let full_snapshot = checked(wire::Snapshot::verify(&full.snapshot, &pair, [83; 32], 0))?;
        assert_eq!(
            full.records.iter().map(Record::bytes).collect::<Vec<_>>(),
            vec![prepared_a.bytes(), decision.bytes(), settled.bytes()]
        );
        let floor = full_snapshot.fields();
        let current =
            a.publication_observe(&a_credentials.read, [84; 32], floor.revision, floor.cut)?;
        let current_snapshot = checked(wire::Snapshot::verify(
            &current.snapshot,
            &pair,
            [84; 32],
            0,
        ))?;
        let mut expected = floor.clone();
        expected.challenge = [84; 32];
        assert!(current.records.is_empty() && current_snapshot.fields() == &expected);
        assert!(current_snapshot.fields().ready);
        assert!(wire::Snapshot::verify(&current.snapshot, &pair, [83; 32], 0).is_err());
        let incremental = a.publication_observe(
            &a_credentials.read,
            [85; 32],
            prepared_a.fields().revision,
            prepared_a.identity(),
        )?;
        assert_eq!(
            incremental
                .records
                .iter()
                .map(Record::bytes)
                .collect::<Vec<_>>(),
            vec![decision.bytes(), settled.bytes()]
        );
        let mut wrong_cut = floor.cut;
        wrong_cut[0] ^= 1;
        for (revision, cut) in [(floor.revision, wrong_cut), (floor.revision + 1, floor.cut)] {
            assert!(matches!(
                a.publication_observe(&a_credentials.read, [86; 32], revision, cut),
                Err(Error::ImmutableConflict)
            ));
        }

        let _guard = a.write.lock().map_err(|_| Error::StorageUnavailable)?;
        a.audit_inner()?;
        a.audit_inner()?;
        let scope = a.publication_scope()?;
        let record_key = scope.row(b'y', Some(&prepared_a.identity()));
        let original_record = a.required(&record_key, RECORD_LEN)?;
        let mut malformed = original_record.clone();
        *malformed.last_mut().ok_or(Error::Invalid)? ^= 1;
        a.db.put_opt(&record_key, malformed, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        assert!(a.audit_inner().is_err());
        a.db.put_opt(&record_key, original_record, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        a.audit_inner()?;

        // A genuine signed but unreferenced row must remain an integrity error
        // even though replay now consumes the transaction's checked records.
        let mut fields = prepared_a.fields().clone();
        fields.request = [81; 32];
        let mut orphan = checked(fields.body())?;
        orphan.extend(
            SigningKey::from_bytes(&[17; 32])
                .sign(&wire::signature_message(&orphan))
                .to_bytes(),
        );
        let orphan = checked(Record::parse(&orphan, &pair))?;
        let orphan_key = scope.row(b'y', Some(&orphan.identity()));
        a.db.put_opt(&orphan_key, orphan.bytes(), &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        assert!(matches!(a.audit_inner(), Err(Error::IntegrityFailure)));
        a.db.delete_opt(&orphan_key, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        a.audit_inner()?;

        let state_key = scope.row(b'w', None);
        let original_state = a.required(&state_key, 208)?;
        let mut changed = State::parse(&original_state)?;
        changed.revision += 1;
        a.db.put_opt(&state_key, changed.encode(), &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        assert!(matches!(a.audit_inner(), Err(Error::IntegrityFailure)));
        a.db.put_opt(&state_key, original_state, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        a.audit_inner()?;

        // An exact current cursor still audits every physical object before
        // signing its otherwise empty incremental observation.
        let object_key = super::super::key(b'O', &[&a.config.namespace, &[31; 32]]);
        let mut corrupted = a_payloads[0].clone();
        corrupted[0] ^= 1;
        a.db.put_opt(&object_key, corrupted, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        drop(_guard);
        // Use the other fresh store for the batch corruption check: a failed
        // guarded audit poisons that Store, so a second call must refuse before
        // auditing again rather than reproduce the first error classification.
        let b_object_key = super::super::key(b'O', &[&b.config.namespace, &[31; 32]]);
        let mut b_corrupted = b.required(&b_object_key, 64)?;
        b_corrupted[0] ^= 1;
        {
            let _guard = b.write.lock().map_err(|_| Error::StorageUnavailable)?;
            b.db.put_opt(&b_object_key, b_corrupted, &durability())
                .map_err(|_| Error::PersistenceUncertain)?;
        }
        assert!(matches!(
            b.publication_get_batch(&b_credentials.read, &ids),
            Err(Error::IntegrityFailure)
        ));
        assert!(matches!(
            a.publication_observe(&a_credentials.read, [87; 32], floor.revision, floor.cut),
            Err(Error::IntegrityFailure)
        ));
        Ok(())
    }
    #[test]
    fn startup_inventory_stream_reads_payloads_once_and_requires_complete_audit() -> Result<()> {
        use crate::Node;
        use std::{
            io::{Read, Write},
            os::unix::net::UnixStream,
            sync::atomic::{AtomicBool, Ordering},
            thread,
            time::Duration,
        };
        struct Listener(Arc<AtomicBool>, Option<thread::JoinHandle<Result<()>>>);
        impl Drop for Listener {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
                if let Some(worker) = self.1.take() {
                    let _ = worker.join();
                }
            }
        }
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
        let root = Temp(std::env::temp_dir().join(format!(
            "pndr-inventory-{}-{}",
            std::process::id(),
            u64::from_be_bytes(suffix)
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root.0)
            .map_err(|_| Error::StorageUnavailable)?;
        let metrics = Arc::new(Metrics::default());
        let (a, ac, payloads, ae, ca) =
            fixture_with_credentials(&root.0.join("a"), metrics.clone(), 17)?;
        let (b, bc, _, be, cb) = fixture_with_credentials(&root.0.join("b"), metrics.clone(), 18)?;
        let pair = Pair {
            capacity: Capacity::S28LocalV1,
            original: [1; 160],
            domains: [&ae, &be].map(|e| wire::Domain {
                service: *e.pin.service(),
                key: *e.pin.public_key(),
                enrollment: e.identity(&metrics),
            }),
        };
        a.enroll_publication(&pair, 0, ZERO)?;
        b.enroll_publication(&pair, 1, ZERO)?;
        let mut parent = ZERO;
        let mut ids = Vec::new();
        for ordinal in 0..3u8 {
            let closure = [ac[2].clone(), bc[2].clone()];
            let statement = Statement {
                capacity: pair.capacity,
                pair: checked(pair.identity())?,
                request: [80 + ordinal; 32],
                kind: wire::PUBLISH,
                generation: ae.lane.writer_generation,
                session: ae.lane.writer_session,
                native: wire::NativeBinding {
                    parent,
                    head: [90 + ordinal; 32],
                    private_manifest: [63; 32],
                    public_record: [64; 32],
                    command: [100 + ordinal; 32],
                    command_kind: 1,
                    archive_digest: [110 + ordinal; 32],
                    archive_length: 64,
                },
                intents: closure.each_ref().map(|c| *c.members.last().unwrap()),
                closure,
                expected: [[0; 112]; 2],
                next_session: ZERO,
                next_grants: [ZERO; 2],
            };
            let id = checked(statement.identity())?;
            let pa = a.publication_prepare(&ca.writer, &statement, None)?;
            let pb = b.publication_prepare(&cb.writer, &statement, Some(&pa))?;
            let decision = a.publication_decide(&ca.writer, id, Some(&pb), true)?;
            let resolved = b.publication_resolve(&cb.recovery, &statement, &pa, &decision)?;
            let settled = a.publication_settle(&ca.recovery, id, &resolved)?;
            checked(wire::Committed::verify(
                &pair,
                statement.clone(),
                [
                    pa.bytes(),
                    pb.bytes(),
                    decision.bytes(),
                    resolved.bytes(),
                    settled.bytes(),
                ],
            ))?;
            // A genuine complete / missing terminal-copy / complete history.
            // The middle item must retain the fresh reconciliation path.
            if ordinal != 1 {
                b.publication_retain_terminal(
                    &cb.recovery,
                    &Transaction {
                        statement: statement.clone(),
                        records: vec![pa, pb, decision, resolved, settled],
                    },
                )?;
            }
            ids.push(id);
            parent = statement.native.head;
        }
        let enrollment = b.test_inventory_enrollment()?;
        let query = [123; 32];
        let request = p::startup_inventory_request(&enrollment, &cb.read, &pair, query)?;
        drop(b);
        let node = Node::open_with_clock(&root.0.join("b"), metrics.clone(), Arc::new(FixedClock))?;
        let retained = node.test_store();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let listener = Listener(
            stop,
            Some(thread::spawn(move || node.serve_current_s28_batches(flag))),
        );
        let capture = |request: &[u8]| -> Result<Vec<Vec<u8>>> {
            let mut stream = UnixStream::connect(root.0.join("b/m.sock"))
                .map_err(|_| Error::StorageUnavailable)?;
            stream
                .set_read_timeout(Some(Duration::from_secs(3)))
                .map_err(|_| Error::StorageUnavailable)?;
            stream
                .write_all(request)
                .map_err(|_| Error::StorageUnavailable)?;
            let mut frames = Vec::new();
            loop {
                let mut length = [0; 4];
                stream
                    .read_exact(&mut length)
                    .map_err(|_| Error::StorageUnavailable)?;
                let length = u32::from_be_bytes(length) as usize;
                if length > p::INVENTORY_FRAME_MAX - 4 {
                    return Err(Error::Invalid);
                }
                let mut frame = vec![0; length + 4];
                frame[..4].copy_from_slice(&(length as u32).to_be_bytes());
                stream
                    .read_exact(&mut frame[4..])
                    .map_err(|_| Error::StorageUnavailable)?;
                let done = frame.get(4..13) != Some(b"PNDRS28R\x03")
                    || frame.get(45) == Some(&p::INVENTORY_COMPLETE);
                frames.push(frame);
                if done {
                    return Ok(frames);
                }
            }
        };
        let decode = |frames: &[Vec<u8>]| {
            let mut frames = frames.iter();
            p::read_startup_inventory(
                || {
                    frames
                        .next()
                        .cloned()
                        .map(Zeroizing::new)
                        .ok_or(Error::Invalid)
                },
                &enrollment,
                &pair,
                query,
                &metrics,
            )
        };
        let before = metrics.snapshot();
        let frames = capture(&request)?;
        assert_eq!(
            metrics.snapshot()[metric::READBACK] - before[metric::READBACK],
            3
        );
        assert!(
            frames
                .iter()
                .filter(|frame| frame[45] == p::INVENTORY_PAGE)
                .count()
                > 1
        );
        let result = decode(&frames)?;
        assert_eq!(result.fetched, payloads);
        assert_eq!(result.payload_bytes, 192);
        assert_eq!(result.transactions.len(), 3);
        for (index, id) in ids.iter().enumerate() {
            assert_eq!(
                result.transactions[id].records.len(),
                if index == 1 { 4 } else { 5 }
            );
        }
        // Truncation, duplicates, crossed nonce, payload corruption and phase
        // reordering must never produce a partially trusted inventory.
        assert!(decode(&frames[..frames.len() - 1]).is_err());
        let mut duplicate = frames.clone();
        duplicate.insert(1, frames[0].clone());
        assert!(decode(&duplicate).is_err());
        let mut changed = frames.clone();
        changed[0][13] ^= 1;
        assert!(decode(&changed).is_err());
        let mut changed = frames.clone();
        *changed[0].last_mut().unwrap() ^= 1;
        assert!(decode(&changed).is_err());
        let mut reordered = frames.clone();
        let head = reordered
            .iter()
            .position(|frame| frame[45] == p::INVENTORY_HEAD)
            .unwrap();
        reordered.swap(0, head);
        assert!(decode(&reordered).is_err());
        let before = metrics.snapshot();
        let wrong = p::startup_inventory_request(&enrollment, &ca.read, &pair, query)?;
        assert!(decode(&capture(&wrong)?).is_err());
        assert_eq!(
            metrics.snapshot()[metric::READBACK] - before[metric::READBACK],
            0
        );
        // Fresh physical corruption after the successful stream is not hidden
        // by it. Earlier provisional payloads still cannot complete the client.
        let object = super::super::key(b'O', &[&retained.config.namespace, &[33; 32]]);
        let mut changed = payloads[2].clone();
        changed[0] ^= 1;
        {
            let _guard = retained
                .write
                .lock()
                .map_err(|_| Error::StorageUnavailable)?;
            retained
                .db
                .put_opt(object, changed, &durability())
                .map_err(|_| Error::PersistenceUncertain)?;
        }
        let refused = capture(&request)?;
        assert!(
            refused
                .iter()
                .any(|frame| frame.get(45) == Some(&p::INVENTORY_OBJECT))
        );
        assert!(
            !refused
                .iter()
                .any(|frame| frame.get(45) == Some(&p::INVENTORY_COMPLETE))
        );
        assert!(decode(&refused).is_err());
        assert!(retained.poisoned.load(Ordering::SeqCst));
        assert!(frames.iter().map(Vec::len).sum::<usize>() < 100_000);
        drop(listener);
        Ok(())
    }
    #[test]
    fn s28_publication_reply_survives_work_but_not_incomplete_ingress() -> Result<()> {
        use crate::{Node, Stage};
        use std::{
            io::{Read, Write},
            net::Shutdown,
            os::unix::net::UnixStream,
            sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
            thread,
            time::Duration,
        };
        struct Listener(Arc<AtomicBool>, Option<thread::JoinHandle<Result<()>>>);
        impl Drop for Listener {
            fn drop(&mut self) {
                self.0.store(true, Ordering::SeqCst);
                if let Some(worker) = self.1.take() {
                    let _ = worker.join();
                }
            }
        }
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
        let root = Temp(std::env::temp_dir().join(format!(
            "pndr-s28-publication-reply-{}-{}",
            std::process::id(),
            u64::from_be_bytes(suffix),
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root.0)
            .map_err(|_| Error::StorageUnavailable)?;
        for current in [false, true] {
            let path = root.0.join(if current { "current" } else { "ordinary" });
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .map_err(|_| Error::StorageUnavailable)?;
            let metrics = Arc::new(Metrics::default());
            let capacity = if current {
                Capacity::DposI5LocalV1
            } else {
                Capacity::S28LocalV1
            };
            let (a, ac, _, ae, credentials) =
                fixture_sized_capacity(&path.join("a"), metrics.clone(), 17, 3, 64, capacity)?;
            let (b, bc, _, be, b_credentials) =
                fixture_sized_capacity(&path.join("b"), metrics.clone(), 18, 3, 64, capacity)?;
            let pair = Pair {
                capacity,
                original: [1; 160],
                domains: [&ae, &be].map(|e| wire::Domain {
                    service: *e.pin.service(),
                    key: *e.pin.public_key(),
                    enrollment: e.identity(&metrics),
                }),
            };
            a.enroll_publication(&pair, 0, ZERO)?;
            b.enroll_publication(&pair, 1, ZERO)?;
            let closure = [ac[2].clone(), bc[2].clone()];
            let statement = Statement {
                capacity: pair.capacity,
                pair: checked(pair.identity())?,
                request: [61; 32],
                kind: wire::PUBLISH,
                generation: ae.lane.writer_generation,
                session: ae.lane.writer_session,
                native: wire::NativeBinding {
                    parent: ZERO,
                    head: [62; 32],
                    private_manifest: [63; 32],
                    public_record: [64; 32],
                    command: [65; 32],
                    command_kind: 1,
                    archive_digest: [66; 32],
                    archive_length: 64,
                },
                intents: closure.each_ref().map(|c| *c.members.last().unwrap()),
                closure,
                expected: [[0; 112]; 2],
                next_session: ZERO,
                next_grants: [ZERO; 2],
            };
            checked(statement.encode())?;
            let prepared_a = if current {
                Some(a.publication_prepare(&credentials.writer, &statement, None)?)
            } else {
                None
            };
            let credentials = if current { b_credentials } else { credentials };
            let server_root = path.join(if current { "b" } else { "a" });
            drop(a);
            drop(b);
            let mut node = Node::open_with_clock(&server_root, metrics, Arc::new(FixedClock))?;
            let calls = Arc::new(AtomicUsize::new(0));
            let observed = calls.clone();
            let delay = Arc::new(AtomicU64::new(if current { 11000 } else { 2100 }));
            let work_delay = delay.clone();
            node.set_hook(Arc::new(move |stage| {
                if stage == Stage::BeforeWork {
                    observed.fetch_add(1, Ordering::SeqCst);
                    thread::sleep(Duration::from_millis(work_delay.load(Ordering::SeqCst)));
                }
                Ok(())
            }));
            let retained = node.test_store();
            let stop = Arc::new(AtomicBool::new(false));
            let flag = stop.clone();
            let mut listener = Listener(
                stop,
                Some(thread::spawn(move || {
                    if current {
                        node.serve_current_s28_batches(flag)
                    } else {
                        node.serve(flag)
                    }
                })),
            );
            let request = request_for_capacity(
                PREPARE,
                &credentials.writer,
                statement.request,
                &prepare_body(&statement, prepared_a.as_ref())?,
                pair.capacity,
            )?;
            let exchange = || -> Result<Vec<u8>> {
                let mut stream = UnixStream::connect(server_root.join("m.sock"))
                    .map_err(|_| Error::StorageUnavailable)?;
                if current {
                    let deadline = crate::laboratory::s04_publication_deadline(
                        std::path::Path::new(crate::laboratory::PRIVATE_SWAPS_S04),
                        pair.capacity,
                        &request,
                    )?;
                    let _scope = crate::laboratory::s23_request_scope(deadline);
                    return Ok(crate::laboratory::exchange_connected(
                        stream,
                        &request,
                        MAX_WIRE,
                        Some(Duration::from_secs(120)),
                    )?
                    .to_vec());
                }
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .map_err(|_| Error::StorageUnavailable)?;
                stream
                    .write_all(&request)
                    .map_err(|_| Error::PersistenceUncertain)?;
                let mut raw = Vec::new();
                stream
                    .read_to_end(&mut raw)
                    .map_err(|_| Error::PersistenceUncertain)?;
                Ok(raw)
            };
            let started = std::time::Instant::now();
            let raw = exchange()?;
            if current {
                assert!(started.elapsed() >= Duration::from_secs(10));
                delay.store(25, Ordering::SeqCst);
            }
            let id = checked(statement.identity())?;
            let saved = retained.publication_get(&credentials.read, id)?;
            assert_eq!(saved.records.len(), if current { 2 } else { 1 });
            let phase = if current {
                wire::PREPARED_B
            } else {
                wire::PREPARED_A
            };
            let record = saved
                .records
                .iter()
                .find(|r| r.fields().phase == phase)
                .ok_or(Error::IntegrityFailure)?;
            checked(record.matches(&statement, phase))?;
            checked(wire::Record::parse(record.bytes(), &pair))?;
            if current {
                assert_eq!(
                    response_body_for_capacity(&raw, PREPARE, &statement.request, pair.capacity)?,
                    record.bytes()
                );
            } else {
                assert!(raw.is_empty());
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            let before_state = retained.publication_state()?.encode();
            let before_funding = retained.publication_funding()?.encode();
            // A reply loss never re-signs or charges the exact prepared retry.
            assert_eq!(
                retained
                    .publication_prepare(&credentials.writer, &statement, prepared_a.as_ref())?
                    .bytes(),
                record.bytes()
            );
            if current {
                let retry = exchange()?;
                assert_eq!(
                    response_body_for_capacity(&retry, PREPARE, &statement.request, pair.capacity)?,
                    record.bytes()
                );
            }
            assert_eq!(retained.publication_state()?.encode(), before_state);
            assert_eq!(retained.publication_funding()?.encode(), before_funding);
            if current {
                // This is the production transport with a shorter inherited
                // absolute parent. A reply loss does not replay the mutation.
                delay.store(300, Ordering::SeqCst);
                let before_calls = calls.load(Ordering::SeqCst);
                {
                    let _parent = crate::laboratory::s23_request_scope(
                        std::time::Instant::now() + Duration::from_millis(80),
                    );
                    assert!(matches!(exchange(), Err(Error::PersistenceUncertain)));
                    // Another phase under the same parent cannot renew it or
                    // dispatch the same mutation again after this timeout.
                    assert!(matches!(exchange(), Err(Error::Invalid)));
                }
                thread::sleep(Duration::from_millis(350));
                assert_eq!(calls.load(Ordering::SeqCst), before_calls + 1);
                assert_eq!(retained.publication_state()?.encode(), before_state);
                assert_eq!(retained.publication_funding()?.encode(), before_funding);
                delay.store(25, Ordering::SeqCst);
                let reconciled = exchange()?;
                assert_eq!(
                    response_body_for_capacity(
                        &reconciled,
                        PREPARE,
                        &statement.request,
                        pair.capacity
                    )?,
                    record.bytes()
                );
                assert_eq!(retained.publication_state()?.encode(), before_state);
                assert_eq!(retained.publication_funding()?.encode(), before_funding);
                let before_calls = calls.load(Ordering::SeqCst);
                {
                    let _expired = crate::laboratory::s23_request_scope(
                        std::time::Instant::now() - Duration::from_millis(1),
                    );
                    assert!(matches!(exchange(), Err(Error::Invalid)));
                }
                assert_eq!(calls.load(Ordering::SeqCst), before_calls);
                for (work, capacity, raw) in [
                    (
                        std::path::Path::new(crate::laboratory::PRIVATE_DPOS_S06),
                        pair.capacity,
                        request.to_vec(),
                    ),
                    (
                        std::path::Path::new(crate::laboratory::PRIVATE_SWAPS_S04),
                        Capacity::S28LocalV1,
                        request.to_vec(),
                    ),
                    (
                        std::path::Path::new(crate::laboratory::PRIVATE_SWAPS_S04),
                        pair.capacity,
                        request[..request.len() - 1].to_vec(),
                    ),
                ] {
                    assert!(matches!(
                        crate::laboratory::s04_publication_deadline(work, capacity, &raw),
                        Err(Error::Invalid)
                    ));
                    assert!(
                        crate::laboratory::exchange_s04_publication(
                            work,
                            capacity,
                            &server_root.join("absent.sock"),
                            &raw,
                        )
                        .is_err()
                    );
                }
                let mut invalid_op = request.to_vec();
                invalid_op[13] = 255;
                assert!(matches!(
                    crate::laboratory::s04_publication_deadline(
                        std::path::Path::new(crate::laboratory::PRIVATE_SWAPS_S04),
                        pair.capacity,
                        &invalid_op,
                    ),
                    Err(Error::Invalid)
                ));
                assert!(
                    crate::laboratory::exchange_s04_publication(
                        std::path::Path::new(crate::laboratory::PRIVATE_SWAPS_S04),
                        pair.capacity,
                        &server_root.join("absent.sock"),
                        &invalid_op,
                    )
                    .is_err()
                );
            }
            let completed = calls.load(Ordering::SeqCst);
            for slow in [false, true] {
                let mut stream = UnixStream::connect(server_root.join("m.sock"))
                    .map_err(|_| Error::StorageUnavailable)?;
                stream
                    .set_read_timeout(Some(Duration::from_secs(4)))
                    .map_err(|_| Error::StorageUnavailable)?;
                stream
                    .write_all(&request[..request.len() - 1])
                    .map_err(|_| Error::StorageUnavailable)?;
                if slow {
                    thread::sleep(Duration::from_millis(2200));
                } else {
                    stream
                        .shutdown(Shutdown::Write)
                        .map_err(|_| Error::StorageUnavailable)?;
                }
                let mut refusal = Vec::new();
                stream
                    .read_to_end(&mut refusal)
                    .map_err(|_| Error::StorageUnavailable)?;
                assert!(
                    response_body_for_capacity(
                        &refusal,
                        PREPARE,
                        &statement.request,
                        pair.capacity
                    )
                    .is_err()
                );
                assert_eq!(calls.load(Ordering::SeqCst), completed);
            }
            retained.audit_inner()?;
            listener.0.store(true, Ordering::SeqCst);
            listener
                .1
                .take()
                .ok_or(Error::Invalid)?
                .join()
                .map_err(|_| Error::StorageUnavailable)??;
        }
        Ok(())
    }
    #[test]
    fn scoped_store_audit_checks_bytes_once_and_rechecks_fresh_corruption() -> Result<()> {
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
        let root = std::env::temp_dir().join(format!(
            "cec-scoped-audit-{}-{}",
            std::process::id(),
            u64::from_be_bytes(suffix)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        let _temp = Temp(root.clone());
        let metrics = Arc::new(Metrics::default());
        let (mut store, closures, payloads) = fixture(&root.join("namespace"), metrics.clone())?;
        struct AdvanceClock(std::sync::atomic::AtomicU64);
        impl a::Clock for AdvanceClock {
            fn seconds(&self) -> Result<u64> {
                Ok(self.0.load(std::sync::atomic::Ordering::SeqCst))
            }
        }
        let clock = Arc::new(AdvanceClock(std::sync::atomic::AtomicU64::new(100)));
        store.clock = clock.clone();
        let _guard = store.write.lock().map_err(|_| Error::StorageUnavailable)?;
        for _ in 0..2 {
            let before = metrics.snapshot();
            store.historical_protection_audit()?;
            // Standalone ledger reconstruction keeps all current/funding and
            // accounting checks, but each repeated O/I/R reference is checked
            // only once in this call. The next call checks every object anew.
            assert_eq!(
                metrics.snapshot()[metric::READBACK] - before[metric::READBACK],
                payloads.len() as u64
            );
        }
        for _ in 0..2 {
            let before = metrics.snapshot();
            store.audit_inner()?;
            let after = metrics.snapshot();
            // association() performs the complete receipt/O/I/R/byte check.
            // A new audit repeats it once per physical object, never zero times.
            assert_eq!(
                after[metric::READBACK] - before[metric::READBACK],
                payloads.len() as u64
            );
        }
        for _ in 0..2 {
            let before = metrics.snapshot();
            store.audit_inner_with(|_, associations, ledger| {
                let ledger = ledger.ok_or(Error::IntegrityFailure)?;
                for closure in &closures {
                    store.publication_validate_closure_checked(
                        closure,
                        true,
                        Some((associations, ledger)),
                    )?;
                }
                Ok(())
            })?;
            assert_eq!(
                metrics.snapshot()[metric::READBACK] - before[metric::READBACK],
                payloads.len() as u64
            );
        }
        {
            // Exercise the production seeded historical path with real S10
            // receipts. Only checked receipt/length metadata is retained.
            let mut checked = super::super::AuditedAssociations {
                rows: BTreeMap::new(),
            };
            for raw in &closures[2].members {
                let member = Association::from_wire(raw)?;
                let (receipt, bytes) = store.association(&member.object)?;
                checked.rows.insert(member.object, (receipt, bytes.len()));
            }
            let ledger = store
                .admission_audit(&checked)?
                .ok_or(Error::IntegrityFailure)?;
            let mut audit = HistoricalClosureAudit {
                checked: Some((&checked, &ledger)),
                ..HistoricalClosureAudit::default()
            };
            let before = metrics.snapshot();
            for closure in &closures {
                let (members, bytes) =
                    store.publication_validate_historical_closure(closure, &mut audit)?;
                assert_eq!(members, closure.members.len() as u64);
                assert_eq!(bytes, members * 64);
            }
            let after = metrics.snapshot();
            for counter in [metric::HASH, metric::VERIFY, metric::LOOKUP] {
                assert_eq!(after[counter], before[counter]);
            }
        }
        let namespace = store.config.namespace;
        for key in [
            super::super::key(b'O', &[&namespace, &[31; 32]]),
            super::super::key(b'I', &[&namespace, &[31; 32]]),
            super::super::key(b'R', &[&namespace, &[5; 32], &[41; 32]]),
            super::super::key(b'P', &[&[6; 32], &[51; 32]]),
        ] {
            let original = store.required(&key, wire::S28Local::MAX_OBJECT_BYTES)?;
            let mut corrupt = original.clone();
            *corrupt.last_mut().ok_or(Error::Invalid)? ^= 1;
            let mut batch = WriteBatch::default();
            batch.put(&key, corrupt);
            store
                .db
                .write_opt(batch, &durability())
                .map_err(|_| Error::PersistenceUncertain)?;
            assert!(matches!(
                store.audit_inner_with(|_, associations, ledger| {
                    store.publication_validate_closure_checked(
                        &closures[2],
                        true,
                        Some((associations, ledger.ok_or(Error::IntegrityFailure)?)),
                    )
                }),
                Err(Error::IntegrityFailure)
            ));
            let mut batch = WriteBatch::default();
            batch.put(&key, original);
            store
                .db
                .write_opt(batch, &durability())
                .map_err(|_| Error::PersistenceUncertain)?;
            let before = metrics.snapshot();
            store.audit_inner()?;
            let after = metrics.snapshot();
            assert_eq!(
                after[metric::READBACK] - before[metric::READBACK],
                payloads.len() as u64
            );
        }
        let expired_at = store
            .fc()?
            .policy
            .max_funded_until
            .checked_add(1)
            .ok_or(Error::Invalid)?;
        clock
            .0
            .store(expired_at, std::sync::atomic::Ordering::SeqCst);
        let expired = store.audit_inner_with(|_, associations, ledger| {
            store.publication_validate_closure_checked(
                &closures[2],
                true,
                Some((associations, ledger.ok_or(Error::IntegrityFailure)?)),
            )
        });
        assert!(
            matches!(expired, Err(Error::Denied)),
            "current protection result={expired:?}"
        );
        Ok(())
    }
    #[test]
    fn escape_reuses_locked_audit_and_preserves_current_decision_guards() -> Result<()> {
        use std::sync::atomic::{AtomicU64, Ordering};
        struct Clock(AtomicU64);
        impl a::Clock for Clock {
            fn seconds(&self) -> Result<u64> {
                Ok(self.0.load(Ordering::SeqCst))
            }
        }
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
        let root = Temp(std::env::temp_dir().join(format!(
            "cec-escape-audit-{}-{}",
            std::process::id(),
            u64::from_be_bytes(suffix),
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root.0)
            .map_err(|_| Error::StorageUnavailable)?;
        let metrics = Arc::new(Metrics::default());
        let (mut a, ac, payloads, ae, a_credentials) =
            fixture_with_credentials(&root.0.join("a"), metrics.clone(), 17)?;
        let (b, bc, _, be, b_credentials) =
            fixture_with_credentials(&root.0.join("b"), Arc::new(Metrics::default()), 18)?;
        let clock = Arc::new(Clock(AtomicU64::new(100)));
        a.clock = clock.clone();
        let pair = Pair {
            capacity: Capacity::S28LocalV1,
            original: [1; 160],
            domains: [&ae, &be].map(|e| wire::Domain {
                service: *e.pin.service(),
                key: *e.pin.public_key(),
                enrollment: e.identity(&metrics),
            }),
        };
        a.enroll_publication(&pair, 0, ZERO)?;
        b.enroll_publication(&pair, 1, ZERO)?;
        let closure = [ac[2].clone(), bc[2].clone()];
        let statement = Statement {
            capacity: pair.capacity,
            pair: checked(pair.identity())?,
            request: [61; 32],
            kind: wire::PUBLISH,
            generation: ae.lane.writer_generation,
            session: ae.lane.writer_session,
            native: wire::NativeBinding {
                parent: ZERO,
                head: [62; 32],
                private_manifest: [63; 32],
                public_record: [64; 32],
                command: [65; 32],
                command_kind: 1,
                archive_digest: [66; 32],
                archive_length: 64,
            },
            intents: closure.each_ref().map(|c| *c.members.last().unwrap()),
            closure,
            expected: [[0; 112]; 2],
            next_session: ZERO,
            next_grants: [ZERO; 2],
        };
        let id = checked(statement.identity())?;
        let prepared_a = a.publication_prepare(&a_credentials.writer, &statement, None)?;
        let prepared_b =
            b.publication_prepare(&b_credentials.writer, &statement, Some(&prepared_a))?;
        let decision = a.publication_decide(&a_credentials.writer, id, Some(&prepared_b), true)?;
        let resolved =
            b.publication_resolve(&b_credentials.recovery, &statement, &prepared_a, &decision)?;
        let settled = a.publication_settle(&a_credentials.recovery, id, &resolved)?;
        checked(wire::Committed::verify(
            &pair,
            statement,
            [
                prepared_a.bytes(),
                prepared_b.bytes(),
                decision.bytes(),
                resolved.bytes(),
                settled.bytes(),
            ],
        ))?;
        let protection_until = a.fc()?.policy.max_funded_until;
        let intent = send_wire::EscapeIntent {
            pair: checked(pair.identity())?,
            command: [71; 32],
            candidate: [72; 32],
            local_state: [73; 32],
            native_head: [62; 32],
            publication: id,
            obligation: [74; 32],
            coverage: [75; 32],
            generation: ae.lane.writer_generation,
            session: ae.lane.writer_session,
            // Keep the intent live after protection expiry to isolate that
            // distinct current-protection check on an existing decision.
            until: protection_until.checked_add(2).ok_or(Error::Invalid)?,
        };
        let funding = a.publication_funding()?;
        let accounting_readbacks = {
            let _guard = a.write.lock().map_err(|_| Error::StorageUnavailable)?;
            let published = a.publication_statement(&id)?;
            let before = metrics.snapshot();
            let checked = a.audit_inner_with(|_, associations, ledger| {
                let ledger = ledger.ok_or(Error::IntegrityFailure)?;
                let before = metrics.snapshot();
                let result = a.publication_validate_closure_checked(
                    &published.closure[0],
                    true,
                    Some((associations, ledger)),
                )?;
                assert_eq!(
                    metrics.snapshot()[metric::READBACK],
                    before[metric::READBACK]
                );
                Ok(result)
            })?;
            assert_eq!(
                metrics.snapshot()[metric::READBACK] - before[metric::READBACK],
                payloads.len() as u64
            );
            let before = metrics.snapshot();
            assert_eq!(
                a.publication_validate_closure(&published, 0, true)?,
                checked
            );
            // The unshared closure checks each member once, then reconstructs
            // a ledger that checks each distinct association once.
            assert_eq!(
                metrics.snapshot()[metric::READBACK] - before[metric::READBACK],
                2 * payloads.len() as u64
            );
            let before = metrics.snapshot();
            // This distinct mutation-accounting ledger remains after the
            // read-only audit callback. Construct only a scratch batch here.
            a.publication_fund_batch(&mut WriteBatch::default(), funding)?;
            let readbacks = metrics.snapshot()[metric::READBACK] - before[metric::READBACK];
            assert_eq!(readbacks, payloads.len() as u64);
            readbacks
        };
        let before = metrics.snapshot();
        let record = a.publication_escape(&a_credentials.writer, &intent)?;
        let verified = send_wire::EscapeDecision::verify(&record, &pair, &intent)
            .map_err(|_| Error::IntegrityFailure)?;
        assert_eq!(verified.recorded_at(), 100);
        let after = metrics.snapshot();
        // The two full audits and separate mutation-accounting ledger remain;
        // the production closure path adds no duplicate physical read.
        assert_eq!(
            after[metric::READBACK] - before[metric::READBACK],
            2 * payloads.len() as u64 + accounting_readbacks
        );
        assert_eq!(after[metric::SYNC_BATCH] - before[metric::SYNC_BATCH], 1);
        assert_eq!(after[metric::WAL_BARRIER] - before[metric::WAL_BARRIER], 1);
        let charged = a.publication_funding()?;
        assert!(
            charged
                == Funding {
                    spent: funding.spent + 2,
                    transactions: funding.transactions + 1,
                    ..funding
                }
        );
        let before = metrics.snapshot();
        assert_eq!(
            a.publication_escape(&a_credentials.writer, &intent)?,
            record
        );
        let after = metrics.snapshot();
        assert_eq!(
            after[metric::READBACK] - before[metric::READBACK],
            payloads.len() as u64
        );
        assert_eq!(after[metric::SYNC_BATCH], before[metric::SYNC_BATCH]);
        assert_eq!(after[metric::WAL_BARRIER] - before[metric::WAL_BARRIER], 1);
        assert!(a.publication_funding()? == charged);
        for changed in [
            send_wire::EscapeIntent {
                native_head: [99; 32],
                ..intent.clone()
            },
            send_wire::EscapeIntent {
                generation: intent.generation + 1,
                ..intent.clone()
            },
        ] {
            assert_eq!(
                a.publication_escape(&a_credentials.writer, &changed),
                Err(Error::ImmutableConflict)
            );
        }
        assert_eq!(
            a.publication_escape(&a_credentials.read, &intent),
            Err(Error::Denied)
        );
        clock.0.store(protection_until + 1, Ordering::SeqCst);
        assert_eq!(
            a.publication_escape(&a_credentials.writer, &intent),
            Err(Error::Denied)
        );
        assert!(a.publication_funding()? == charged);
        // Even a repeated old intent must freshly check physical bytes before
        // considering its retained signed decision. No request-spanning memo.
        let object_key = super::super::key(b'O', &[&a.config.namespace, &[31; 32]]);
        let mut corrupted = payloads[0].clone();
        corrupted[0] ^= 1;
        {
            let _guard = a.write.lock().map_err(|_| Error::StorageUnavailable)?;
            a.db.put_opt(&object_key, corrupted, &durability())
                .map_err(|_| Error::PersistenceUncertain)?;
        }
        assert_eq!(
            a.publication_escape(&a_credentials.writer, &intent),
            Err(Error::IntegrityFailure)
        );
        Ok(())
    }
    #[test]
    fn protection_visit_rechecks_clock_for_every_set() -> Result<()> {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct VisitClock {
            calls: AtomicUsize,
            later: u64,
        }
        impl a::Clock for VisitClock {
            fn seconds(&self) -> Result<u64> {
                Ok(if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    100
                } else {
                    self.later
                })
            }
        }
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
        let root = Temp(std::env::temp_dir().join(format!(
            "cec-protection-clock-{}-{}",
            std::process::id(),
            u64::from_be_bytes(suffix)
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root.0)
            .map_err(|_| Error::StorageUnavailable)?;
        let (mut store, closures, _) =
            fixture(&root.0.join("namespace"), Arc::new(Metrics::default()))?;
        let _guard = store.write.lock().map_err(|_| Error::StorageUnavailable)?;
        let audit = store.historical_protection_audit()?;
        let until = store.fc()?.policy.max_funded_until;
        for audited in [false, true] {
            for (later, expected, visited, calls) in [
                (100, Ok(()), 3, 3),
                (until, Err(Error::Denied), 1, 2),
                (99, Err(Error::Invalid), 1, 2),
                (0, Err(Error::Invalid), 1, 2),
            ] {
                let clock = Arc::new(VisitClock {
                    calls: AtomicUsize::new(0),
                    later,
                });
                store.clock = clock.clone();
                let mut accepted = 0;
                let check = |_: &a::Protected| {
                    accepted += 1;
                    Ok(())
                };
                let result = if audited {
                    store.with_audited_current_protections(&audit, &closures[2].sets, check)
                } else {
                    store.with_retained_protections(&closures[2].sets, true, check)
                };
                assert_eq!(result, expected);
                assert_eq!(accepted, visited);
                assert_eq!(clock.calls.load(Ordering::SeqCst), calls);
            }
        }
        Ok(())
    }
    #[test]
    fn closure_index_preserves_exact_associations_and_duplicate_coverage() -> Result<()> {
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
        let root = Temp(std::env::temp_dir().join(format!(
            "cec-closure-index-{}-{}",
            std::process::id(),
            u64::from_be_bytes(suffix)
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root.0)
            .map_err(|_| Error::StorageUnavailable)?;
        let (store, closures, _) =
            fixture(&root.0.join("namespace"), Arc::new(Metrics::default()))?;
        let _guard = store.write.lock().map_err(|_| Error::StorageUnavailable)?;
        store.audit_inner_with(|_, associations, ledger| {
            let ledger = ledger.ok_or(Error::IntegrityFailure)?;
            let check = |closure: &wire::Closure, expected| {
                assert_eq!(
                    store.publication_validate_closure_checked(
                        closure,
                        true,
                        Some((associations, ledger)),
                    ),
                    expected
                );
                let mut audit = HistoricalClosureAudit {
                    checked: Some((associations, ledger)),
                    ..HistoricalClosureAudit::default()
                };
                assert_eq!(
                    store.publication_validate_historical_closure(closure, &mut audit),
                    expected
                );
            };
            let original = &closures[2];
            check(original, Ok((3, 192)));
            let mut reordered = original.clone();
            reordered.members.reverse();
            check(&reordered, Ok((3, 192)));
            // Change each field independently while retaining a valid wire
            // encoding. An object match cannot replace association equality.
            for offset in [0, 35, 36, 68, 107, 108] {
                let mut changed = original.clone();
                changed.members[0][offset] = changed.members[0][offset].wrapping_add(1);
                check(&changed, Err(Error::Denied));
            }
            let mut duplicate = original.clone();
            duplicate.members.push(original.members[0]);
            check(&duplicate, Err(Error::Denied));
            let mut uncovered = original.clone();
            uncovered.sets.pop();
            check(&uncovered, Err(Error::Denied));
            let mut outside = original.clone();
            outside.members.pop();
            check(&outside, Err(Error::Denied));
            Ok(())
        })
    }
    #[test]
    fn cumulative_historical_closures_reuse_one_audit_and_fresh_corruption_refuses() -> Result<()> {
        let mut suffix = [0; 8];
        getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
        let unique = u64::from_be_bytes(suffix);
        let root = std::env::temp_dir().join(format!(
            "cec-historical-audit-{}-{unique}",
            std::process::id()
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        let _temp = Temp(root.clone());
        let metrics = Arc::new(Metrics::default());
        // Provisioning requires an absent namespace beneath an existing
        // owner-private parent; the temporary parent itself is not a store.
        let (store, closures, payloads) = fixture(&root.join("namespace"), metrics.clone())?;
        let _guard = store.write.lock().map_err(|_| Error::StorageUnavailable)?;
        let before = metrics.snapshot();
        for closure in &closures {
            let mut separate = HistoricalClosureAudit::default();
            store.publication_validate_historical_closure(closure, &mut separate)?;
        }
        let separate = metrics.snapshot();
        let mut shared = HistoricalClosureAudit::default();
        for closure in &closures {
            store.publication_validate_historical_closure(closure, &mut shared)?;
        }
        let reused = metrics.snapshot();
        for counter in [metric::HASH, metric::LOOKUP] {
            assert!(reused[counter] - separate[counter] < separate[counter] - before[counter]);
        }
        // The store's exact-byte signature memo is already warm from the
        // genuine fixture's preceding audits (both deltas can be zero).
        // Sharing closure facts must introduce no additional verification.
        assert!(
            reused[metric::VERIFY] - separate[metric::VERIFY]
                <= separate[metric::VERIFY] - before[metric::VERIFY]
        );
        // Every object is now cached. Repeating cumulative closures must do no
        // DB lookup, signature check or hash: a full ledger reload would do all.
        for closure in &closures {
            store.publication_validate_historical_closure(closure, &mut shared)?;
        }
        let repeated = metrics.snapshot();
        for counter in [metric::HASH, metric::VERIFY, metric::LOOKUP] {
            assert_eq!(repeated[counter], reused[counter]);
        }
        drop(shared);
        let namespace = store.config.namespace;
        let object_key = super::super::key(b'O', &[&namespace, &[31; 32]]);
        let mut corrupted = payloads[0].clone();
        corrupted[0] ^= 1;
        let mut batch = WriteBatch::default();
        batch.put(&object_key, &corrupted);
        store
            .db
            .write_opt(batch, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        let mut fresh = HistoricalClosureAudit::default();
        assert!(matches!(
            store.publication_validate_historical_closure(&closures[2], &mut fresh),
            Err(Error::IntegrityFailure)
        ));
        drop(fresh);
        let mut batch = WriteBatch::default();
        batch.put(&object_key, &payloads[0]);
        let protection_key = super::super::key(b'P', &[&[6; 32], &[51; 32]]);
        let original = store.required(&protection_key, a::MAX_PROTECTED)?;
        let mut corrupted = original.clone();
        *corrupted.last_mut().ok_or(Error::Invalid)? ^= 1;
        batch.put(&protection_key, &corrupted);
        store
            .db
            .write_opt(batch, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        assert!(
            store
                .publication_validate_historical_closure(
                    &closures[2],
                    &mut HistoricalClosureAudit::default()
                )
                .is_err()
        );
        let mut batch = WriteBatch::default();
        batch.put(&protection_key, &original);
        batch.delete(&object_key);
        store
            .db
            .write_opt(batch, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        assert!(matches!(
            store.publication_validate_historical_closure(
                &closures[2],
                &mut HistoricalClosureAudit::default()
            ),
            Err(Error::Denied)
        ));
        Ok(())
    }
}
