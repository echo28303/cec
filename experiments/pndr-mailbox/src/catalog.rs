//! S11 authenticated LOCAL prefix, never wallet/current-history/financial authority.
//! Fresh enrollment and immutable provider-local events; no wire append endpoint.
use super::admission::{Association, Policy, Protected};
use super::*;
pub const CAP_BODY: usize = 179;
pub const CAP_LEN11: usize = 243;
pub const HEAD_BODY: usize = 243;
pub const HEAD_LEN: usize = 307;
pub const HEADER: usize = 289;
pub const PAGE_REQUEST: usize = 316;
pub const MAX_REQUEST11: usize = 605;
pub const MAX_RESPONSE11: usize = 16384;
pub const MAX_EVENT: usize = 1619;
pub const MAX_PAGE: usize = 13140;
pub const MAX_CONFIG: usize = 8192;
pub(super) const HEAD_KEY: &[u8] = b"H\x01";
const SECTION_LEN: usize = 300;

pub(crate) struct Cursor<'a> {
    raw: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    pub(crate) fn new(raw: &'a [u8]) -> Self {
        Self { raw, pos: 0 }
    }
    pub(crate) fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.pos.checked_add(n).ok_or(Error::Invalid)?;
        let out = self.raw.get(self.pos..end).ok_or(Error::Invalid)?;
        self.pos = end;
        Ok(out)
    }
    pub(crate) fn id(&mut self) -> Result<Id> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    pub(crate) fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    pub(crate) fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()) as usize)
    }
    pub(crate) fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    pub(crate) fn end(&self) -> Result<()> {
        if self.pos == self.raw.len() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
#[derive(Clone)]
pub struct DiscoverFields {
    namespace: Id,
    catalog: Id,
    grant: Id,
    generation: u64,
    max_page: u8,
}
impl DiscoverFields {
    pub fn new(
        namespace: Id,
        catalog: Id,
        grant: Id,
        generation: u64,
        max_page: u8,
    ) -> Result<Self> {
        if generation == 0 || !(1..=8).contains(&max_page) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            namespace,
            catalog,
            grant,
            generation,
            max_page,
        })
    }
    pub(crate) fn encode(&self, pin: &Pin) -> Result<Vec<u8>> {
        if self.generation == 0 || !(1..=8).contains(&self.max_page) {
            return Err(Error::Invalid);
        }
        let mut v = b"PNDRS11C\x01".to_vec();
        for id in [
            pin.network(),
            pin.service(),
            &self.namespace,
            &self.catalog,
            &self.grant,
        ] {
            v.extend_from_slice(id)
        }
        v.extend_from_slice(&self.generation.to_be_bytes());
        v.extend_from_slice(&[1, self.max_page]);
        Ok(v)
    }
}
#[derive(Clone)]
pub struct Discover {
    raw: Zeroizing<Vec<u8>>,
    fields: DiscoverFields,
}
impl Discover {
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn max_page(&self) -> u8 {
        self.fields.max_page
    }
    pub fn parse(raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() != CAP_LEN11 || &raw[..9] != b"PNDRS11C\x01" {
            return Err(Error::Denied);
        }
        let mut c = Cursor::new(&raw[9..CAP_BODY]);
        if c.id()? != *pin.network() || c.id()? != *pin.service() {
            return Err(Error::Denied);
        }
        let (namespace, catalog, grant, generation) = (c.id()?, c.id()?, c.id()?, c.u64()?);
        if c.u8()? != 1 {
            return Err(Error::Denied);
        }
        let fields = DiscoverFields::new(namespace, catalog, grant, generation, c.u8()?)?;
        c.end()?;
        if fields.encode(pin)? != raw[..CAP_BODY] {
            return Err(Error::Invalid);
        }
        pin.verify_s11(1, &raw[..CAP_BODY], &raw[CAP_BODY..], m)?;
        Ok(Self {
            raw: Zeroizing::new(raw.to_vec()),
            fields,
        })
    }
}
pub fn maximum_events(p: &Policy) -> Result<u64> {
    let n = p
        .lifetime_reservations
        .checked_add(p.protected_sets)
        .and_then(|x| x.checked_add(p.completion_records))
        .ok_or(Error::Invalid)?;
    if n == 0 || n > p.capacity.max_catalog_events() as u64 {
        return Err(Error::Invalid);
    }
    Ok(n)
}
pub fn reserved_metadata(p: &Policy) -> Result<u64> {
    maximum_events(p)?
        .checked_mul((MAX_EVENT + 10) as u64)
        .and_then(|x| x.checked_add(42 + 2 * MAX_CONFIG as u64))
        .ok_or(Error::Invalid)
}
pub(super) struct CatalogConfig {
    pub catalog: Id,
    pub max_events: u64,
    pub reserved: u64,
    pub discover: Discover,
}
impl CatalogConfig {
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut v = b"PNDRS11F\x01".to_vec();
        v.extend_from_slice(&self.catalog);
        v.extend_from_slice(&self.max_events.to_be_bytes());
        v.extend_from_slice(&self.reserved.to_be_bytes());
        v.extend_from_slice(self.discover.bytes());
        v
    }
    pub(super) fn parse(
        raw: &[u8],
        pin: &Pin,
        namespace: &Id,
        p: &Policy,
        m: &Metrics,
    ) -> Result<Self> {
        if raw.len() != SECTION_LEN || &raw[..9] != b"PNDRS11F\x01" {
            return Err(Error::IntegrityFailure);
        }
        let mut c = Cursor::new(&raw[9..]);
        let catalog = c.id()?;
        let max_events = c.u64()?;
        let reserved = c.u64()?;
        let discover = Discover::parse(c.take(CAP_LEN11)?, pin, m)?;
        c.end()?;
        if max_events != maximum_events(p)?
            || reserved < reserved_metadata(p)?
            || reserved
                > p.capacity.max_catalog_events() as u64 * (MAX_EVENT + 10) as u64
                    + 42
                    + 2 * MAX_CONFIG as u64
            || discover.fields.namespace != *namespace
            || discover.fields.catalog != catalog
            || discover.fields.generation != p.generation
        {
            return Err(Error::IntegrityFailure);
        }
        let out = Self {
            catalog,
            max_events,
            reserved,
            discover,
        };
        if out.encode() != raw {
            return Err(Error::IntegrityFailure);
        }
        Ok(out)
    }
}
pub(super) fn wrap_config(
    base: &[u8],
    funding: &[u8],
    catalog: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut v = Zeroizing::new(b"PNDRS11N\x01".to_vec());
    for section in [base, funding, catalog] {
        v.extend_from_slice(&(section.len() as u32).to_be_bytes());
        v.extend_from_slice(section)
    }
    if v.len() > MAX_CONFIG {
        return Err(Error::Invalid);
    }
    Ok(v)
}
pub(crate) fn config_sections(raw: &[u8]) -> Result<(&[u8], &[u8], &[u8])> {
    if raw.len() > MAX_CONFIG || raw.len() < 9 || &raw[..9] != b"PNDRS11N\x01" {
        return Err(Error::IntegrityFailure);
    }
    let mut c = Cursor::new(&raw[9..]);
    let n = c.u32()?;
    let base = c.take(n)?;
    let n = c.u32()?;
    let funding = c.take(n)?;
    let n = c.u32()?;
    let cat = c.take(n)?;
    c.end()?;
    if base.len() < 118
        || super::namespace_config_capacity(base).is_err()
        || funding.len() > admission::CONFIG_MAX
        || cat.len() != SECTION_LEN
        || *wrap_config(base, funding, cat)? != raw
    {
        return Err(Error::IntegrityFailure);
    }
    Ok((base, funding, cat))
}
#[derive(Clone)]
pub struct Enrollment {
    pin: Pin,
    namespace: Id,
    catalog: Id,
    config: Id,
    max_events: u64,
    account: Id,
    policy: Id,
    generation: u64,
    discover: Discover,
    read: Capability,
}
impl Enrollment {
    /// Inputs are independently retained at provisioning, before any deposit.
    pub fn new(
        pin: Pin,
        namespace: Id,
        catalog: Id,
        config: Id,
        max_events: u64,
        account: Id,
        policy: Id,
        generation: u64,
        discover: Discover,
        read: Capability,
        m: &Metrics,
    ) -> Result<Self> {
        let discover = Discover::parse(discover.bytes(), &pin, m)?;
        let read = Capability::parse(read.bytes(), &pin, m)?;
        if max_events == 0
            || max_events > read.grant().capacity.max_catalog_events() as u64
            || generation == 0
            || discover.fields.namespace != namespace
            || discover.fields.catalog != catalog
            || discover.fields.generation != generation
            || read.grant().namespace != namespace
            || read.grant().right != 2
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            pin,
            namespace,
            catalog,
            config,
            max_events,
            account,
            policy,
            generation,
            discover,
            read,
        })
    }
    pub fn pin(&self) -> &Pin {
        &self.pin
    }
    pub fn namespace(&self) -> &Id {
        &self.namespace
    }
    pub fn catalog(&self) -> &Id {
        &self.catalog
    }
    pub fn config_digest(&self) -> &Id {
        &self.config
    }
    pub fn max_events(&self) -> u64 {
        self.max_events
    }
    pub fn account(&self) -> &Id {
        &self.account
    }
    pub fn policy(&self) -> &Id {
        &self.policy
    }
    pub fn generation(&self) -> u64 {
        self.generation
    }
    pub fn discover(&self) -> &Discover {
        &self.discover
    }
    pub fn read(&self) -> &Capability {
        &self.read
    }
    pub fn anchor(&self, m: &Metrics) -> Id {
        anchor(&self.pin, &self.namespace, &self.catalog, &self.config, m)
    }
}
fn anchor(pin: &Pin, ns: &Id, catalog: &Id, config: &Id, m: &Metrics) -> Id {
    let mut v = b"CEC-PNDR-S11-EMPTY\x01".to_vec();
    for id in [pin.network(), pin.service(), ns, catalog, config] {
        v.extend_from_slice(id)
    }
    hash(&v, m)
}
#[derive(Clone)]
pub(crate) struct HeadFields {
    pub enrollment: Enrollment,
    pub challenge: Id,
    pub count: u64,
    pub tail: Id,
}
impl HeadFields {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let e = &self.enrollment;
        if self.count > e.max_events {
            return Err(Error::Invalid);
        }
        let mut v = b"PNDRS11H\x01".to_vec();
        for id in [
            e.pin.network(),
            e.pin.service(),
            &e.namespace,
            &e.catalog,
            &e.config,
            &self.challenge,
        ] {
            v.extend_from_slice(id)
        }
        v.extend_from_slice(&self.count.to_be_bytes());
        v.extend_from_slice(&self.tail);
        v.extend_from_slice(&[1, 1]);
        Ok(v)
    }
}
#[derive(Clone)]
pub struct Head {
    raw: Vec<u8>,
    challenge: Id,
    count: u64,
    tail: Id,
}
impl Head {
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn tail(&self) -> Id {
        self.tail
    }
    pub fn identity(&self, m: &Metrics) -> Id {
        let mut v = b"CEC-PNDR-S11-SNAPSHOT\x01".to_vec();
        v.extend_from_slice(&(HEAD_BODY as u32).to_be_bytes());
        v.extend_from_slice(&self.raw[..HEAD_BODY]);
        hash(&v, m)
    }
    pub fn verify(raw: &[u8], e: &Enrollment, challenge: &Id, m: &Metrics) -> Result<Self> {
        if raw.len() != HEAD_LEN || &raw[..9] != b"PNDRS11H\x01" {
            return Err(Error::Invalid);
        }
        let mut c = Cursor::new(&raw[9..HEAD_BODY]);
        for expected in [
            e.pin.network(),
            e.pin.service(),
            &e.namespace,
            &e.catalog,
            &e.config,
            challenge,
        ] {
            if c.id()? != *expected {
                return Err(Error::Denied);
            }
        }
        let count = c.u64()?;
        let tail = c.id()?;
        if c.u8()? != 1 || c.u8()? != 1 {
            return Err(Error::Invalid);
        }
        c.end()?;
        if count > e.max_events || (count == 0 && tail != e.anchor(m)) {
            return Err(Error::IntegrityFailure);
        }
        e.pin
            .verify_s11(2, &raw[..HEAD_BODY], &raw[HEAD_BODY..], m)?;
        Ok(Self {
            raw: raw.to_vec(),
            challenge: *challenge,
            count,
            tail,
        })
    }
}
fn event_key(seq: u64) -> Vec<u8> {
    let mut k = b"C\x01".to_vec();
    k.extend_from_slice(&seq.to_be_bytes());
    k
}
fn event_bytes(seq: u64, prev: &Id, kind: u8, receipt: &[u8]) -> Result<Vec<u8>> {
    if seq == 0 || !matches!(kind, 1..=3) || receipt.len() > admission::MAX_PROTECTED {
        return Err(Error::Invalid);
    }
    let mut v = b"PNDRS11E\x01".to_vec();
    v.extend_from_slice(&seq.to_be_bytes());
    v.extend_from_slice(prev);
    v.push(kind);
    v.extend_from_slice(&(receipt.len() as u32).to_be_bytes());
    v.extend_from_slice(receipt);
    Ok(v)
}
fn event_hash(raw: &[u8], m: &Metrics) -> Id {
    let mut v = b"CEC-PNDR-S11-ENTRY\x01".to_vec();
    v.extend_from_slice(&(raw.len() as u32).to_be_bytes());
    v.extend_from_slice(raw);
    hash(&v, m)
}
fn parse_event(raw: &[u8]) -> Result<(u64, Id, u8, &[u8])> {
    if raw.len() < 54 || raw.len() > MAX_EVENT || &raw[..9] != b"PNDRS11E\x01" {
        return Err(Error::Invalid);
    }
    let mut c = Cursor::new(&raw[9..]);
    let seq = c.u64()?;
    let prev = c.id()?;
    let kind = c.u8()?;
    let n = c.u32()?;
    let r = c.take(n)?;
    c.end()?;
    if event_bytes(seq, &prev, kind, r)? != raw {
        return Err(Error::Invalid);
    }
    Ok((seq, prev, kind, r))
}
#[derive(Clone)]
pub(crate) struct PageFields {
    pub snapshot: Id,
    pub query: Id,
    pub start: u64,
    pub limit: u8,
    pub next: u64,
    pub more: bool,
    pub events: Vec<Vec<u8>>,
}
impl PageFields {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        if !(1..=8).contains(&self.limit)
            || self.events.len() > self.limit as usize
            || self.start.checked_add(self.events.len() as u64) != Some(self.next)
        {
            return Err(Error::Invalid);
        }
        let mut v = b"PNDRS11P\x01".to_vec();
        v.extend_from_slice(&self.snapshot);
        v.extend_from_slice(&self.query);
        v.extend_from_slice(&self.start.to_be_bytes());
        v.push(self.limit);
        v.push(self.events.len() as u8);
        v.extend_from_slice(&self.next.to_be_bytes());
        v.push(u8::from(self.more));
        for e in &self.events {
            parse_event(e)?;
            v.extend_from_slice(&(e.len() as u32).to_be_bytes());
            v.extend_from_slice(e)
        }
        if v.len() + 64 > MAX_PAGE {
            return Err(Error::Invalid);
        }
        Ok(v)
    }
}
#[derive(Clone)]
pub struct Page {
    raw: Vec<u8>,
    fields: PageFields,
}
impl Page {
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn returned(&self) -> usize {
        self.fields.events.len()
    }
    pub(crate) fn parse(raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() < 156 || raw.len() > MAX_PAGE || &raw[..9] != b"PNDRS11P\x01" {
            return Err(Error::Invalid);
        }
        let end = raw.len() - 64;
        let mut c = Cursor::new(&raw[9..end]);
        let snapshot = c.id()?;
        let query = c.id()?;
        let start = c.u64()?;
        let limit = c.u8()?;
        let returned = c.u8()?;
        let next = c.u64()?;
        let more = c.u8()?;
        if !(1..=8).contains(&limit)
            || returned > limit
            || more > 1
            || start.checked_add(returned as u64) != Some(next)
        {
            return Err(Error::Invalid);
        }
        let mut events = Vec::with_capacity(returned as usize);
        for _ in 0..returned {
            let n = c.u32()?;
            if n > MAX_EVENT {
                return Err(Error::Invalid);
            }
            let e = c.take(n)?;
            parse_event(e)?;
            events.push(e.to_vec())
        }
        c.end()?;
        pin.verify_s11(3, &raw[..end], &raw[end..], m)?;
        let fields = PageFields {
            snapshot,
            query,
            start,
            limit,
            next,
            more: more == 1,
            events,
        };
        if fields.encode() != Ok(raw[..end].to_vec()) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            raw: raw.to_vec(),
            fields,
        })
    }
}
#[derive(Clone, Copy)]
pub struct Floor {
    count: u64,
    hash: Id,
}
impl Floor {
    pub fn independently_retained(count: u64, hash: Id) -> Self {
        Self { count, hash }
    }
}
#[derive(Debug, PartialEq, Eq)]
pub enum ClientError {
    Refused(Error),
    KnownRollback,
    KnownFork,
    Incomplete,
}
impl From<Error> for ClientError {
    fn from(e: Error) -> Self {
        Self::Refused(e)
    }
}
// Produced by HistoricalProtectionAudit::catalog_sources from the physical/S10
// pass of the same immutable Store audit. Those passes and Store::enrollment
// use the same Store.signer.pin; these opaque types already authenticate their
// exact encoded bytes. Pin binds its service ID to its signing public key.
pub(super) enum CatalogSource<'a> {
    Object(&'a Receipt),
    Protection(&'a Protected),
    Renewal(&'a Protected),
}
impl CatalogSource<'_> {
    fn key(&self) -> (u8, Vec<u8>) {
        match self {
            Self::Object(record) => (1, record.bytes().to_vec()),
            Self::Protection(record) => (2, record.bytes().to_vec()),
            Self::Renewal(record) => (3, record.bytes().to_vec()),
        }
    }
}

struct History {
    objects: Vec<Receipt>,
    sets: BTreeMap<(Id, Id), Protected>,
    operations: BTreeSet<(u8, Id, Id)>,
}
impl History {
    fn new() -> Self {
        Self {
            objects: vec![],
            sets: BTreeMap::new(),
            operations: BTreeSet::new(),
        }
    }
    fn accept(&mut self, kind: u8, raw: &[u8], e: &Enrollment, m: &Metrics) -> Result<()> {
        if kind == 1 {
            if raw.len() != super::super::protocol::RECEIPT_LEN {
                return Err(Error::Invalid);
            }
            let object = raw[170..202].try_into().unwrap();
            let r = Receipt::verify(raw, &e.pin, &e.namespace, &object, m)?;
            self.accept_object(r, e)
        } else {
            // Historical service assertion: no received field is caller intent.
            let r = Protected::parse(raw, &e.pin, m)?;
            self.accept_protected(kind, r, e, m)
        }
    }
    // Only catalog_audit may use this after exact (kind, bytes) source matching.
    // Remote catalog verification always enters through accept above.
    fn accept_source(
        &mut self,
        source: CatalogSource<'_>,
        e: &Enrollment,
        m: &Metrics,
    ) -> Result<()> {
        match source {
            CatalogSource::Object(record) => self.accept_object(record.clone(), e),
            CatalogSource::Protection(record) => self.accept_protected(2, record.clone(), e, m),
            CatalogSource::Renewal(record) => self.accept_protected(3, record.clone(), e, m),
        }
    }
    fn accept_object(&mut self, r: Receipt, e: &Enrollment) -> Result<()> {
        let f = r.fields();
        if r.bytes()[10..42] != *e.pin.network()
            || r.bytes()[42..74] != *e.pin.service()
            || f.namespace != e.namespace
            || f.length as usize > e.read.grant().capacity.max_object()
            || f.sequence != self.objects.len() as u64 + 1
            || f.generation != e.generation
            || self.objects.iter().any(|x| x.fields().object == f.object)
            || !self.operations.insert((1, f.put_grant, f.put_request))
        {
            return Err(Error::IntegrityFailure);
        }
        self.objects.push(r);
        Ok(())
    }
    fn accept_protected(
        &mut self,
        kind: u8,
        r: Protected,
        e: &Enrollment,
        m: &Metrics,
    ) -> Result<()> {
        let f = r.fields();
        if r.bytes()[11..43] != *e.pin.network()
            || r.bytes()[43..75] != *e.pin.service()
            || f.namespace != e.namespace
            || f.account != e.account
            || f.policy != e.policy
            || f.generation != e.generation
            || !self
                .operations
                .insert((kind, f.operation_grant, f.operation_request))
            || f.members.iter().any(|a| {
                !self
                    .objects
                    .iter()
                    .any(|o| Association::from_receipt(o) == *a)
            })
        {
            return Err(Error::IntegrityFailure);
        }
        let origin = (f.original_grant, f.original_request);
        if kind == 2 {
            if f.step != 0
                || f.previous != [0; 32]
                || f.original_grant != f.operation_grant
                || f.original_request != f.operation_request
                || f.recorded_at != f.admitted_at
                || self.sets.contains_key(&origin)
                || admission::cost(f.units, f.admitted_at, f.until)? != f.charge
            {
                return Err(Error::IntegrityFailure);
            }
        } else if kind == 3 {
            let prior = self.sets.get(&origin).ok_or(Error::IntegrityFailure)?;
            let p = prior.fields();
            if f.step != p.step + 1
                || f.previous != prior.body_identity(m)
                || f.members != p.members
                || f.admitted_at != p.admitted_at
                || f.units != p.units
                || f.recorded_at < p.recorded_at
                || f.recorded_at >= p.until
                || admission::cost(f.units, p.until, f.until)? != f.charge
            {
                return Err(Error::IntegrityFailure);
            }
        } else {
            return Err(Error::Invalid);
        }
        self.sets.insert(origin, r);
        Ok(())
    }
}
pub struct Verifier {
    enrollment: Enrollment,
    head: Head,
    next: u64,
    tail: Id,
    history: History,
    floor: Option<Floor>,
    floor_seen: bool,
}
/// Only a completely verified provider-local prefix. Contains no monetary authority.
pub struct VerifiedCatalogPrefix {
    count: u64,
    tail: Id,
    objects: Vec<Receipt>,
    retained_sets: Vec<Protected>,
    renewal_count: u64,
}
impl VerifiedCatalogPrefix {
    pub fn count(&self) -> u64 {
        self.count
    }
    pub fn tail(&self) -> Id {
        self.tail
    }
    pub fn objects(&self) -> &[Receipt] {
        &self.objects
    }
    /// Every original protected-set identity in the authenticated lifetime
    /// prefix, including expired sets. A renewal changes its latest term, never
    /// removes its immutable membership or creates a new original identity.
    pub fn retained_sets(&self) -> &[Protected] {
        &self.retained_sets
    }
    pub fn renewal_count(&self) -> u64 {
        self.renewal_count
    }
    pub fn class(&self) -> &'static str {
        "AUTHENTICATED_LOCAL_PREFIX"
    }
    pub fn coverage(&self) -> &'static str {
        "MATERIALIZATIONS_AND_PROTECTION_EVENTS"
    }
}
impl Verifier {
    /// Authenticate an exact previously retained signed head and its complete
    /// event sequence. No unsigned page is manufactured: the head commits the
    /// chain, and every event's receipt/history is checked exactly as on pages.
    pub fn from_retained_events(
        enrollment: Enrollment,
        head: &[u8],
        challenge: Id,
        events: &[Vec<u8>],
        m: &Metrics,
    ) -> std::result::Result<VerifiedCatalogPrefix, ClientError> {
        let mut verifier = Self::begin(enrollment, head, challenge, None, m)?;
        if events.len() as u64 != verifier.head.count
            || events.len() as u64 > verifier.enrollment.max_events
        {
            return Err(ClientError::Incomplete);
        }
        for raw in events {
            let (sequence, previous, kind, receipt) = parse_event(raw)?;
            if sequence != verifier.next + 1 || previous != verifier.tail {
                return Err(ClientError::Incomplete);
            }
            verifier
                .history
                .accept(kind, receipt, &verifier.enrollment, m)?;
            verifier.tail = event_hash(raw, m);
            verifier.next += 1;
        }
        verifier.finish()
    }

    pub fn begin(
        enrollment: Enrollment,
        raw: &[u8],
        challenge: Id,
        floor: Option<Floor>,
        m: &Metrics,
    ) -> std::result::Result<Self, ClientError> {
        let head = Head::verify(raw, &enrollment, &challenge, m)?;
        let tail = enrollment.anchor(m);
        if let Some(f) = floor {
            if f.count > head.count {
                return Err(ClientError::KnownRollback);
            }
            if (f.count == head.count && f.hash != head.tail) || (f.count == 0 && f.hash != tail) {
                return Err(ClientError::KnownFork);
            }
        }
        Ok(Self {
            enrollment,
            head,
            next: 0,
            tail,
            history: History::new(),
            floor,
            floor_seen: floor.is_none_or(|f| f.count == 0),
        })
    }
    pub fn accept(
        &mut self,
        raw: &[u8],
        query: Id,
        limit: u8,
        m: &Metrics,
    ) -> std::result::Result<(), ClientError> {
        let p = Page::parse(raw, &self.enrollment.pin, m)?;
        let f = &p.fields;
        if limit == 0
            || limit > self.enrollment.discover.max_page()
            || f.snapshot != self.head.identity(m)
            || f.query != query
        {
            return Err(Error::Denied.into());
        }
        let expected = (self
            .head
            .count
            .checked_sub(self.next)
            .ok_or(Error::IntegrityFailure)?)
        .min(limit as u64);
        if f.start != self.next
            || f.limit != limit
            || f.events.len() as u64 != expected
            || f.next
                != self
                    .next
                    .checked_add(expected)
                    .ok_or(Error::IntegrityFailure)?
            || f.more != (f.next < self.head.count)
        {
            return Err(ClientError::Incomplete);
        }
        // Validate on temporary bounded state; a rejected page never advances coverage.
        let mut history = History {
            objects: self.history.objects.clone(),
            sets: self.history.sets.clone(),
            operations: self.history.operations.clone(),
        };
        let mut tail = self.tail;
        let mut next = self.next;
        let mut floor_seen = self.floor_seen;
        for raw in &f.events {
            let (seq, prev, kind, r) = parse_event(raw)?;
            if seq != next + 1 || prev != tail {
                return Err(ClientError::Incomplete);
            }
            history.accept(kind, r, &self.enrollment, m)?;
            tail = event_hash(raw, m);
            next += 1;
            if let Some(f) = self.floor {
                if next == f.count {
                    if tail != f.hash {
                        return Err(ClientError::KnownFork);
                    }
                    floor_seen = true
                }
            }
        }
        self.history = history;
        self.tail = tail;
        self.next = next;
        self.floor_seen = floor_seen;
        Ok(())
    }
    pub fn finish(self) -> std::result::Result<VerifiedCatalogPrefix, ClientError> {
        if self.next != self.head.count || self.tail != self.head.tail || !self.floor_seen {
            return Err(ClientError::Incomplete);
        }
        Ok(VerifiedCatalogPrefix {
            count: self.next,
            tail: self.tail,
            objects: self.history.objects,
            renewal_count: self
                .history
                .operations
                .iter()
                .filter(|(kind, _, _)| *kind == 3)
                .count() as u64,
            retained_sets: self.history.sets.into_values().collect(),
        })
    }
}
pub struct Header11 {
    pub op: u8,
    pub capability: Discover,
    pub query: Id,
    pub length: usize,
}
impl Header11 {
    pub fn parse(declared: usize, raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() != HEADER || &raw[..9] != b"PNDRS11Q\x01" || !matches!(raw[9], 1 | 2) {
            return Err(Error::Invalid);
        }
        let length = u32::from_be_bytes(raw[285..289].try_into().unwrap()) as usize;
        if declared > MAX_REQUEST11
            || HEADER.checked_add(length) != Some(declared)
            || length != if raw[9] == 1 { 0 } else { PAGE_REQUEST }
        {
            return Err(Error::Invalid);
        }
        Ok(Self {
            op: raw[9],
            capability: Discover::parse(&raw[10..253], pin, m)?,
            query: raw[253..285].try_into().unwrap(),
            length,
        })
    }
}
pub fn request(op: u8, cap: &Discover, query: Id, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if body.len() > PAGE_REQUEST {
        return Err(Error::Invalid);
    }
    let mut v = Zeroizing::new(Vec::new());
    v.extend_from_slice(&((HEADER + body.len()) as u32).to_be_bytes());
    v.extend_from_slice(b"PNDRS11Q\x01");
    v.push(op);
    v.extend_from_slice(cap.bytes());
    v.extend_from_slice(&query);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    Ok(v)
}
pub fn page_body(head: &Head, offset: u64, limit: u8) -> Vec<u8> {
    let mut v = head.raw.clone();
    v.extend_from_slice(&offset.to_be_bytes());
    v.push(limit);
    v
}
pub(crate) fn response(op: u8, query: &Id, value: Result<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(vec![0; 4]);
    v.extend_from_slice(b"PNDRS11R\x01");
    v.push(op);
    match value {
        Ok(x) => {
            v.push(0);
            v.extend_from_slice(query);
            v.extend_from_slice(&x)
        }
        Err(e) => {
            v.push(e as u8);
            v.extend_from_slice(query)
        }
    }
    let n = (v.len() - 4) as u32;
    v[..4].copy_from_slice(&n.to_be_bytes());
    v
}
pub fn response_body<'a>(raw: &'a [u8], op: u8, query: &Id) -> Result<&'a [u8]> {
    if raw.len() < 47
        || raw.len() > 4 + MAX_RESPONSE11
        || u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize != raw.len() - 4
        || &raw[4..13] != b"PNDRS11R\x01"
        || raw[13] != op
        || raw[15..47] != *query
    {
        return Err(Error::Invalid);
    }
    if raw[14] != 0 {
        if raw.len() != 47 {
            return Err(Error::Invalid);
        }
        return Err(Error::from_byte(raw[14]).ok_or(Error::Invalid)?);
    }
    Ok(&raw[47..])
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Discover,
    Read,
}
impl Store {
    /// Authenticate complete canonical records against their own registry first;
    /// a genuine wrong-type credential still grants no requested right.
    pub fn authorize_catalog_access(&self, raw: &[u8], access: Access) -> Result<()> {
        match raw.len() {
            super::super::protocol::CAP_LEN => {
                let cap = Capability::parse(raw, &self.signer.pin, &self.metrics)?;
                self.authorize(&cap, cap.grant().right)?;
                if access == Access::Read && cap.grant().right == 2 {
                    Ok(())
                } else {
                    Err(Error::Denied)
                }
            }
            admission::PERMISSION_LEN => {
                let cap = admission::Permission::verify(raw, &self.signer.pin, &self.metrics)?;
                self.authorize10(&cap)?;
                Err(Error::Denied)
            }
            CAP_LEN11 => {
                let cap = Discover::parse(raw, &self.signer.pin, &self.metrics)?;
                let c = self.cc()?;
                if cap.bytes() != c.discover.bytes() || access != Access::Discover {
                    return Err(Error::Denied);
                }
                if self.poisoned.load(Ordering::SeqCst) {
                    return Err(Error::StorageUnavailable);
                }
                Ok(())
            }
            _ => Err(Error::Denied),
        }
    }
    fn cc(&self) -> Result<&CatalogConfig> {
        self.config.catalog.as_ref().ok_or(Error::Denied)
    }
    fn enrollment(&self) -> Result<Enrollment> {
        let c = self.cc()?;
        let p = &self
            .config
            .funded
            .as_ref()
            .ok_or(Error::IntegrityFailure)?
            .policy;
        Enrollment::new(
            self.pin(),
            self.config.namespace,
            c.catalog,
            hash(&self.config.raw, &self.metrics),
            c.max_events,
            p.account,
            p.id,
            p.generation,
            c.discover.clone(),
            self.config
                .grants
                .iter()
                .find(|g| g.grant().right == 2)
                .ok_or(Error::IntegrityFailure)?
                .clone(),
            &self.metrics,
        )
    }
    pub fn provision_catalog(
        root: &Path,
        network: Id,
        namespace: Id,
        limits: Limits,
        grants: Vec<Grant>,
        policy: Policy,
        permissions: Vec<admission::PermissionFields>,
        discover: DiscoverFields,
        reserved: u64,
        metrics: Arc<Metrics>,
    ) -> Result<(admission::FundedProvisioned, Enrollment)> {
        if reserved < reserved_metadata(&policy)? {
            return Err(Error::Invalid);
        }
        let (legacy, funded) = Self::provision_inner_catalog(
            root,
            network,
            namespace,
            limits,
            grants,
            Some((policy, permissions)),
            Some((discover, reserved)),
            metrics.clone(),
        )?;
        let f = funded.ok_or(Error::IntegrityFailure)?;
        let store = Self::open(root, metrics)?;
        let enrollment = store.enrollment()?;
        Ok((
            admission::FundedProvisioned {
                legacy,
                permissions: f.permissions,
                policy: f.policy,
            },
            enrollment,
        ))
    }
    pub fn authorize11(&self, cap: &Discover) -> Result<()> {
        self.authorize_catalog_access(cap.bytes(), Access::Discover)
    }
    pub(super) fn catalog_row_limit(&self) -> Result<usize> {
        let original = if self.config.capacity == super::publication::wire::Capacity::S28LocalV1 {
            // Every lifetime reservation, protected member/set, catalog event,
            // completion record and publication journal row has a finite slot.
            let l = super::publication::wire::S28Local::MAX_MEMBERS;
            16 * l
                + 8 * super::publication::wire::S28Local::MAX_SETS
                + super::publication::wire::S28Local::MAX_CATALOG_EVENTS
                + 16 * super::publication::wire::S28Local::MAX_PUBLICATIONS
                + 4 * super::publication::wire::S28Local::COMPLETION_RECORDS
                + 1024
        } else if let Some(c) = &self.config.catalog {
            1600 + c.max_events as usize + 1
        } else if self.funded() {
            1600
        } else {
            3 * self.config.capacity.max_catalog_events() + 12
        };
        // Only the explicit S13 opt-in adds migration rows. DB read errors
        // propagate instead of silently widening or weakening the scan ceiling.
        let extra = if self
            .read(b"m\x01\x00", super::migration::FINITE_METADATA_BYTES)?
            .is_some()
        {
            super::migration::MAX_ROWS
        } else {
            0
        };
        Ok(original + extra)
    }
    pub(super) fn catalog_key(&self, k: &[u8], v: &[u8]) -> bool {
        self.config.catalog.is_some()
            && ((k == HEAD_KEY && v.len() == 40)
                || (k.len() == 10 && k[..2] == *b"C\x01" && v.len() <= MAX_EVENT))
    }
    fn head_state(&self) -> Result<(u64, Id)> {
        let v = self.required(HEAD_KEY, 40)?;
        if v.len() != 40 {
            return Err(Error::IntegrityFailure);
        }
        Ok((
            u64::from_be_bytes(v[..8].try_into().unwrap()),
            v[8..].try_into().unwrap(),
        ))
    }
    pub(super) fn catalog_append(
        &self,
        b: &mut WriteBatch,
        kind: u8,
        receipt: &[u8],
    ) -> Result<()> {
        if self.config.catalog.is_none() {
            return Ok(());
        }
        let c = self.cc()?;
        let (count, tail) = self.head_state()?;
        let seq = count.checked_add(1).ok_or(Error::IntegrityFailure)?;
        if seq > c.max_events {
            return Err(Error::IntegrityFailure);
        }
        let raw = event_bytes(seq, &tail, kind, receipt)?;
        let next = event_hash(&raw, &self.metrics);
        b.put(event_key(seq), &raw);
        let mut h = seq.to_be_bytes().to_vec();
        h.extend_from_slice(&next);
        b.put(HEAD_KEY, h);
        Ok(())
    }
    pub(super) fn catalog_committed(&self, kind: u8) -> Result<()> {
        if self.config.catalog.is_none() || !matches!(kind, 2..=4) {
            return Ok(());
        }
        let (count, _) = self.head_state()?;
        let raw = self.required(&event_key(count), MAX_EVENT)?;
        let (_, _, event_kind, _) = parse_event(&raw)?;
        if event_kind != kind - 1 {
            return Err(Error::IntegrityFailure);
        }
        self.metrics.add(
            match kind {
                2 => metric::CAT_MATERIALIZED,
                3 => metric::CAT_PROTECTED,
                _ => metric::CAT_RENEWED,
            },
            1,
        );
        self.metrics.add(metric::CAT_EVENT_BYTES, raw.len() as u64);
        self.metrics.add(metric::READBACK, 1);
        Ok(())
    }
    pub(super) fn catalog_audit(
        &self,
        ledger: Option<&admission::HistoricalProtectionAudit>,
        associations: &super::AuditedAssociations,
    ) -> Result<()> {
        if self.config.catalog.is_none() {
            return Ok(());
        }
        let e = self.enrollment()?;
        let (count, tail) = self.head_state()?;
        if count > e.max_events {
            return Err(Error::IntegrityFailure);
        }
        let mut expected: BTreeMap<_, _> = ledger
            .ok_or(Error::IntegrityFailure)?
            .catalog_sources(associations)?
            .into_iter()
            .map(|source| (source.key(), source))
            .collect();
        if expected.len() as u64 != count {
            return Err(Error::IntegrityFailure);
        }
        let mut history = History::new();
        let mut prev = e.anchor(&self.metrics);
        let mut found = 0;
        let mut it = self.db.raw_iterator();
        it.seek(b"C\x01");
        while it.valid() && it.key().is_some_and(|k| k.starts_with(b"C\x01")) {
            found += 1;
            it.next()
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        if found != count {
            return Err(Error::IntegrityFailure);
        }
        for seq in 1..=count {
            let raw = self.required(&event_key(seq), MAX_EVENT)?;
            let (i, p, k, r) = parse_event(&raw).map_err(|_| Error::IntegrityFailure)?;
            if i != seq || p != prev {
                return Err(Error::IntegrityFailure);
            }
            let source = expected
                .remove(&(k, r.to_vec()))
                .ok_or(Error::IntegrityFailure)?;
            history
                .accept_source(source, &e, &self.metrics)
                .map_err(|_| Error::IntegrityFailure)?;
            prev = event_hash(&raw, &self.metrics)
        }
        if !expected.is_empty() || prev != tail {
            return Err(Error::IntegrityFailure);
        }
        self.metrics.add(metric::CAT_AUDIT, 1);
        Ok(())
    }
    pub fn handle11(&self, h: &Header11, body: &[u8]) -> Result<Vec<u8>> {
        self.authorize11(&h.capability)?;
        if body.len() != h.length {
            return Err(Error::Invalid);
        }
        // PAGE bounds and overflow precede all DB lookup and response allocation.
        let page = if h.op == 2 {
            let offset = u64::from_be_bytes(body[HEAD_LEN..HEAD_LEN + 8].try_into().unwrap());
            let limit = body[HEAD_LEN + 8];
            if limit == 0
                || limit > h.capability.max_page()
                || offset.checked_add(limit as u64).is_none()
            {
                return Err(Error::Invalid);
            }
            Some((offset, limit))
        } else {
            None
        };
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        self.guarded((|| {
            let e = self.enrollment()?;
            let parsed = if let Some((offset, limit)) = page {
                let challenge: Id = body[169..201].try_into().unwrap();
                let head = Head::verify(&body[..HEAD_LEN], &e, &challenge, &self.metrics)?;
                if offset > head.count {
                    return Err(Error::Invalid);
                }
                Some((head, offset, limit))
            } else {
                None
            };
            self.audit_inner()?;
            self.barrier()?;
            let (count, tail) = self.head_state()?;
            if let Some((head, offset, limit)) = parsed {
                if head.count > count {
                    return Err(Error::Denied);
                }
                let prefix = if head.count == 0 {
                    e.anchor(&self.metrics)
                } else {
                    event_hash(
                        &self.required(&event_key(head.count), MAX_EVENT)?,
                        &self.metrics,
                    )
                };
                if prefix != head.tail {
                    return Err(Error::IntegrityFailure);
                }
                let returned = (head.count - offset).min(limit as u64);
                let mut events = Vec::with_capacity(returned as usize);
                for i in offset + 1..=offset + returned {
                    events.push(self.required(&event_key(i), MAX_EVENT)?)
                }
                let page = self.signer.catalog_page(PageFields {
                    snapshot: head.identity(&self.metrics),
                    query: h.query,
                    start: offset,
                    limit,
                    next: offset + returned,
                    more: offset + returned < head.count,
                    events,
                })?;
                self.metrics.add(metric::CAT_PAGE, 1);
                self.metrics.add(metric::CAT_RETURNED_EVENTS, returned);
                Ok(page.raw)
            } else {
                let head = self.signer.catalog_head(HeadFields {
                    enrollment: e,
                    challenge: h.query,
                    count,
                    tail,
                })?;
                self.metrics.add(metric::CAT_OPEN, 1);
                self.metrics.add(metric::CAT_DECLARED_EVENTS, count);
                Ok(head.raw)
            }
        })())
    }
    #[cfg(test)]
    pub fn test_discover(&self, f: DiscoverFields) -> Result<Discover> {
        self.signer.catalog_capability(f)
    }
    #[cfg(test)]
    pub fn test_head(&self, e: Enrollment, challenge: Id, count: u64, tail: Id) -> Result<Head> {
        self.signer.catalog_head(HeadFields {
            enrollment: e,
            challenge,
            count,
            tail,
        })
    }
    #[cfg(test)]
    pub fn test_page(
        &self,
        head: &Head,
        query: Id,
        start: u64,
        limit: u8,
        events: Vec<Vec<u8>>,
        more: bool,
    ) -> Result<Page> {
        self.signer.catalog_page(PageFields {
            snapshot: head.identity(&self.metrics),
            query,
            start,
            limit,
            next: start + events.len() as u64,
            more,
            events,
        })
    }
}
#[cfg(test)]
pub fn test_events(page: &Page) -> Vec<Vec<u8>> {
    page.fields.events.clone()
}
#[cfg(test)]
pub fn corrupt_catalog_stopped(root: &Path, mode: u8) -> Result<()> {
    private_root(root)?;
    verify_db_files(&root.join("db"))?;
    let db = DB::open(&options(false), root.join("db")).map_err(|_| Error::StorageUnavailable)?;
    let mut b = WriteBatch::default();
    match mode {
        0 => b.delete(HEAD_KEY),
        1 => b.delete(event_key(2)),
        2 => {
            let k = event_key(1);
            let mut v = db
                .get(&k)
                .map_err(|_| Error::StorageUnavailable)?
                .ok_or(Error::IntegrityFailure)?;
            v[54 + 170] ^= 1;
            b.put(k, v)
        }
        _ => return Err(Error::Invalid),
    }
    db.write_opt(b, &durability())
        .map_err(|_| Error::PersistenceUncertain)
}

pub(super) fn provisioned_section(
    discover: Discover,
    p: &Policy,
    reserved: u64,
) -> Result<Vec<u8>> {
    if reserved < reserved_metadata(p)? {
        return Err(Error::Invalid);
    }
    Ok(CatalogConfig {
        catalog: discover.fields.catalog,
        max_events: maximum_events(p)?,
        reserved,
        discover,
    }
    .encode())
}
pub(super) fn initial_anchor(pin: &Pin, ns: &Id, c: &CatalogConfig, raw: &[u8], m: &Metrics) -> Id {
    anchor(pin, ns, &c.catalog, &hash(raw, m), m)
}

#[cfg(test)]
pub fn test_event_hash(raw: &[u8], m: &Metrics) -> Result<Id> {
    parse_event(raw)?;
    Ok(event_hash(raw, m))
}

#[cfg(test)]
mod retained_event_tests {
    use super::*;

    fn enrollment(
        signer: &ServiceSigner,
        namespace: Id,
        generation: u64,
        metrics: &Metrics,
    ) -> Enrollment {
        let discover = signer
            .catalog_capability(
                DiscoverFields::new(namespace, [3; 32], [7; 32], generation, 8).unwrap(),
            )
            .unwrap();
        let read = signer
            .capability(Grant {
                capacity: Capacity::Legacy,
                namespace,
                id: [8; 32],
                right: 2,
                max_object: 16,
                max_bytes: 1024,
                max_objects: 64,
                generation,
            })
            .unwrap();
        Enrollment::new(
            signer.pin.clone(),
            namespace,
            [3; 32],
            [4; 32],
            64,
            [5; 32],
            [6; 32],
            generation,
            discover,
            read,
            metrics,
        )
        .unwrap()
    }

    fn history_records(
        signer: &ServiceSigner,
        e: &Enrollment,
        metrics: &Metrics,
    ) -> (Receipt, Protected, Protected) {
        let signed = signer
            .receipt(ReceiptFields {
                namespace: e.namespace,
                put_grant: [7; 32],
                put_request: [10; 32],
                object: [20; 32],
                length: 3,
                digest: hash(&[21; 3], metrics),
                sequence: 1,
                generation: e.generation,
            })
            .unwrap();
        let object = Receipt::verify(
            signed.bytes(),
            &e.pin,
            &e.namespace,
            &signed.fields().object,
            metrics,
        )
        .unwrap();
        let members = vec![Association::from_receipt(&object)];
        let units = admission::set_units(&members).unwrap();
        let protection = signer
            .protected(admission::ProtectedFields {
                namespace: e.namespace,
                account: e.account,
                policy: e.policy,
                original_grant: [30; 32],
                original_request: [31; 32],
                operation_grant: [30; 32],
                operation_request: [31; 32],
                previous: [0; 32],
                generation: e.generation,
                admitted_at: 100,
                recorded_at: 100,
                until: 200,
                charge: admission::cost(units, 100, 200).unwrap(),
                units,
                step: 0,
                members,
            })
            .unwrap();
        let mut next = protection.fields().clone();
        next.operation_grant = [32; 32];
        next.operation_request = [33; 32];
        next.previous = protection.body_identity(metrics);
        next.recorded_at = 150;
        next.until = 300;
        next.charge = admission::cost(units, 200, 300).unwrap();
        next.step = 1;
        let renewal = signer.protected(next).unwrap();
        (object, protection, renewal)
    }

    #[test]
    fn same_audit_sources_preserve_history_without_duplicate_authentication() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[51; 32], [1; 32], metrics.clone()).unwrap();
        let enrollment = enrollment(&signer, [2; 32], 1, &metrics);
        let (object, protection, renewal) = history_records(&signer, &enrollment, &metrics);
        let before = metrics.snapshot()[metric::VERIFY];
        let mut local = History::new();
        for source in [
            CatalogSource::Object(&object),
            CatalogSource::Protection(&protection),
            CatalogSource::Renewal(&renewal),
        ] {
            local.accept_source(source, &enrollment, &metrics).unwrap();
        }
        assert_eq!(metrics.snapshot()[metric::VERIFY], before);

        // The remote entry point still authenticates every raw record, even
        // when these exact bytes were already accepted by the local audit.
        let mut remote = History::new();
        for (kind, raw) in [
            (1, object.bytes()),
            (2, protection.bytes()),
            (3, renewal.bytes()),
        ] {
            remote.accept(kind, raw, &enrollment, &metrics).unwrap();
        }
        assert_eq!(metrics.snapshot()[metric::VERIFY] - before, 3);
        assert_eq!(local.operations, remote.operations);
        assert_eq!(local.objects.len(), 1);
        assert_eq!(local.objects[0].bytes(), remote.objects[0].bytes());
        assert_eq!(local.sets.len(), 1);
        assert_eq!(
            local.sets.keys().collect::<Vec<_>>(),
            remote.sets.keys().collect::<Vec<_>>()
        );
        let origin = (
            protection.fields().original_grant,
            protection.fields().original_request,
        );
        assert_eq!(local.sets[&origin].bytes(), renewal.bytes());
        assert_eq!(local.sets[&origin].bytes(), remote.sets[&origin].bytes());
    }

    #[test]
    fn same_audit_sources_keep_context_renewal_and_raw_authentication_refusals() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[51; 32], [1; 32], metrics.clone()).unwrap();
        let e = enrollment(&signer, [2; 32], 1, &metrics);
        let (object, protection, renewal) = history_records(&signer, &e, &metrics);
        let foreign = ServiceSigner::from_seed(&[52; 32], [1; 32], metrics.clone()).unwrap();
        let other_network = ServiceSigner::from_seed(&[51; 32], [99; 32], metrics.clone()).unwrap();
        let mut wrong_account = e.clone();
        wrong_account.account = [99; 32];
        let mut wrong_policy = e.clone();
        wrong_policy.policy = [99; 32];
        for context in [
            enrollment(&foreign, e.namespace, 1, &metrics),
            enrollment(&other_network, e.namespace, 1, &metrics),
            enrollment(&signer, [99; 32], 1, &metrics),
            enrollment(&signer, e.namespace, 2, &metrics),
            wrong_account,
            wrong_policy,
        ] {
            let mut history = History::new();
            assert!(
                history
                    .accept_source(CatalogSource::Object(&object), &context, &metrics)
                    .and_then(|()| history.accept_source(
                        CatalogSource::Protection(&protection),
                        &context,
                        &metrics
                    ))
                    .is_err()
            );
        }

        let mut without_origin = History::new();
        without_origin
            .accept_source(CatalogSource::Object(&object), &e, &metrics)
            .unwrap();
        assert_eq!(
            without_origin.accept_source(CatalogSource::Renewal(&renewal), &e, &metrics),
            Err(Error::IntegrityFailure)
        );
        let mut changed = renewal.fields().clone();
        changed.previous = [99; 32];
        let wrong_previous = signer.protected(changed).unwrap();
        let mut history = History::new();
        history
            .accept_source(CatalogSource::Object(&object), &e, &metrics)
            .unwrap();
        history
            .accept_source(CatalogSource::Protection(&protection), &e, &metrics)
            .unwrap();
        assert_eq!(
            history.accept_source(CatalogSource::Renewal(&wrong_previous), &e, &metrics),
            Err(Error::IntegrityFailure)
        );

        for (kind, raw, body_offset) in [
            (1, object.bytes(), 206),
            (2, protection.bytes(), 171),
            (3, renewal.bytes(), 171),
        ] {
            // Tampered body and signature remain untrusted at the remote raw
            // boundary; each refusal actually executes signature verification.
            for offset in [body_offset, raw.len() - 1] {
                let mut changed = raw.to_vec();
                changed[offset] ^= 1;
                let before = metrics.snapshot()[metric::VERIFY];
                assert_eq!(
                    History::new().accept(kind, &changed, &e, &metrics),
                    Err(Error::Denied)
                );
                assert_eq!(metrics.snapshot()[metric::VERIFY], before + 1);
            }
        }
    }

    #[test]
    fn retained_signed_head_rejects_changed_missing_or_reordered_events() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[51; 32], [1; 32], metrics.clone()).unwrap();
        let namespace = [2; 32];
        let enrollment = enrollment(&signer, namespace, 1, &metrics);
        let mut events = Vec::new();
        let mut tail = enrollment.anchor(&metrics);
        for index in 0..2u8 {
            let receipt = signer
                .receipt(ReceiptFields {
                    namespace,
                    put_grant: [7; 32],
                    put_request: [10 + index; 32],
                    object: [20 + index; 32],
                    length: 3,
                    digest: hash(&[index; 3], &metrics),
                    sequence: u64::from(index) + 1,
                    generation: 1,
                })
                .unwrap();
            let event = event_bytes(u64::from(index) + 1, &tail, 1, receipt.bytes()).unwrap();
            tail = event_hash(&event, &metrics);
            events.push(event);
        }
        let challenge = [9; 32];
        let head = signer
            .catalog_head(HeadFields {
                enrollment: enrollment.clone(),
                challenge,
                count: 2,
                tail,
            })
            .unwrap();
        let verify = |raw: &[u8], query: Id, events: &[Vec<u8>]| {
            Verifier::from_retained_events(enrollment.clone(), raw, query, events, &metrics)
        };
        assert_eq!(
            verify(head.bytes(), challenge, &events)
                .unwrap()
                .objects()
                .len(),
            2
        );
        assert!(verify(head.bytes(), challenge, &events[..1]).is_err());
        let mut reversed = events.clone();
        reversed.reverse();
        assert!(verify(head.bytes(), challenge, &reversed).is_err());
        let mut changed = events.clone();
        *changed[0].last_mut().unwrap() ^= 1;
        assert!(verify(head.bytes(), challenge, &changed).is_err());
        assert!(verify(head.bytes(), [11; 32], &events).is_err());
        let mut bad_signature = head.bytes().to_vec();
        *bad_signature.last_mut().unwrap() ^= 1;
        assert!(verify(&bad_signature, challenge, &events).is_err());
    }
}
