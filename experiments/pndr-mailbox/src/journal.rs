//! S12e provider-local prepaid journal. Every receipt has LOCAL authority only.
//! Bearer credentials are retained only in private configuration/registry/retry rows.
use super::admission::{Association, FundedProvisioned, PermissionFields, Policy, Protected};
use super::catalog::{Cursor, DiscoverFields};
use super::*;

pub const READ: u8 = 1;
pub const WRITER: u8 = 2;
pub const RECOVERY: u8 = 3;
pub const PREPARE: u8 = 1;
pub const SELECT: u8 = 2;
pub const OBSERVE: u8 = 3;
pub const FENCE: u8 = 4;
pub const CAP_BODY: usize = 306;
pub const CAP_LEN12: usize = 370;
pub const HEADER: usize = 416;
pub const MAX_WIRE: usize = 65536;
pub const MAX_BODY: usize = 1024;
pub const MAX_CUT: usize = 32768;
pub const MAX_RECORD: usize = 1024;
pub const MAX_SELECT_RECORD: usize = 512;
pub const MAX_CONFIG12: usize = 16384;
pub const MAX_PREPARES: u8 = 8;
pub const MAX_SELECTIONS: u8 = 8;
pub const MAX_FENCES: u8 = 4;
pub const MAX_MUTATIONS: u8 = 20;
pub const RESERVED_METADATA: u64 = 131072;
const STATE: &[u8] = b"j\x01";
pub(super) const REGISTRY: &[u8] = b"g\x01";

#[derive(Clone, PartialEq, Eq)]
pub struct LaneFields {
    pub lane: Id,
    pub config: Id,
    pub writer_generation: u64,
    pub writer_session: Id,
    pub writer_grant: Id,
    pub read_grant: Id,
    pub recovery_grant: Id,
}
impl LaneFields {
    fn validate(&self) -> Result<()> {
        if self.writer_generation == 0
            || self.writer_session == [0; 32]
            || self.writer_grant == self.read_grant
            || self.writer_grant == self.recovery_grant
            || self.read_grant == self.recovery_grant
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
#[derive(Clone)]
pub struct Enrollment {
    pub pin: Pin,
    pub namespace: Id,
    pub account: Id,
    pub policy: Id,
    pub lane: LaneFields,
    pub base_digest: Id,
}
impl Enrollment {
    pub fn encode(&self) -> Vec<u8> {
        let mut v = b"PNDRJ12I\x01".to_vec();
        for id in [
            self.pin.network(),
            self.pin.service(),
            self.pin.public_key(),
            &self.namespace,
            &self.account,
            &self.policy,
            &self.lane.lane,
            &self.lane.config,
            &self.lane.writer_session,
            &self.lane.writer_grant,
            &self.lane.read_grant,
            &self.lane.recovery_grant,
            &self.base_digest,
        ] {
            v.extend_from_slice(id);
        }
        v.extend_from_slice(&self.lane.writer_generation.to_be_bytes());
        v.extend_from_slice(&[MAX_PREPARES, MAX_SELECTIONS, MAX_FENCES]);
        v.extend_from_slice(&RESERVED_METADATA.to_be_bytes());
        v
    }
    pub fn parse(raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() != 444 || &raw[..9] != b"PNDRJ12I\x01" {
            return Err(Error::Invalid);
        }
        let mut c = Cursor::new(&raw[9..]);
        if c.id()? != *pin.network() || c.id()? != *pin.service() || c.id()? != *pin.public_key() {
            return Err(Error::Denied);
        }
        let namespace = c.id()?;
        let account = c.id()?;
        let policy = c.id()?;
        let lane = LaneFields {
            lane: c.id()?,
            config: c.id()?,
            writer_session: c.id()?,
            writer_grant: c.id()?,
            read_grant: c.id()?,
            recovery_grant: c.id()?,
            writer_generation: 0,
        };
        let base_digest = c.id()?;
        let mut lane = lane;
        lane.writer_generation = c.u64()?;
        if c.take(3)? != [MAX_PREPARES, MAX_SELECTIONS, MAX_FENCES] || c.u64()? != RESERVED_METADATA
        {
            return Err(Error::Invalid);
        }
        c.end()?;
        lane.validate()?;
        let e = Self {
            pin: pin.clone(),
            namespace,
            account,
            policy,
            lane,
            base_digest,
        };
        if e.encode() != raw {
            return Err(Error::Invalid);
        }
        let _ = e.identity(m);
        Ok(e)
    }
    pub fn identity(&self, m: &Metrics) -> Id {
        journal_hash(1, &self.encode(), m)
    }
    pub fn initial(&self, m: &Metrics) -> Expected {
        Expected {
            revision: 0,
            cut: self.identity(m),
            selected: [0; 32],
            generation: self.lane.writer_generation,
            session: self.lane.writer_session,
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct CapabilityFields {
    pub namespace: Id,
    pub account: Id,
    pub policy: Id,
    pub lane: Id,
    pub config: Id,
    pub grant: Id,
    pub session: Id,
    pub generation: u64,
    pub right: u8,
}
impl CapabilityFields {
    pub(crate) fn encode(&self, pin: &Pin) -> Result<Vec<u8>> {
        if !matches!(self.right, READ | WRITER | RECOVERY)
            || (self.right == WRITER && (self.generation == 0 || self.session == [0; 32]))
            || (self.right != WRITER && (self.generation != 0 || self.session != [0; 32]))
        {
            return Err(Error::Invalid);
        }
        let mut v = b"PNDRJ12C\x01".to_vec();
        for id in [
            pin.network(),
            pin.service(),
            &self.namespace,
            &self.account,
            &self.policy,
            &self.lane,
            &self.config,
            &self.grant,
            &self.session,
        ] {
            v.extend_from_slice(id);
        }
        v.extend_from_slice(&self.generation.to_be_bytes());
        v.push(self.right);
        Ok(v)
    }
    fn enrolled(&self, e: &Enrollment) -> bool {
        self.namespace == e.namespace
            && self.account == e.account
            && self.policy == e.policy
            && self.lane == e.lane.lane
            && self.config == e.lane.config
    }
}
/// Deliberately no Debug implementation. Never include these bytes in public cuts.
#[derive(Clone)]
pub struct Capability12 {
    raw: Zeroizing<Vec<u8>>,
    fields: CapabilityFields,
}
impl Capability12 {
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn fields(&self) -> &CapabilityFields {
        &self.fields
    }
    pub fn parse(raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() != CAP_LEN12 || &raw[..9] != b"PNDRJ12C\x01" {
            return Err(Error::Denied);
        }
        let mut c = Cursor::new(&raw[9..CAP_BODY]);
        if c.id()? != *pin.network() || c.id()? != *pin.service() {
            return Err(Error::Denied);
        }
        let fields = CapabilityFields {
            namespace: c.id()?,
            account: c.id()?,
            policy: c.id()?,
            lane: c.id()?,
            config: c.id()?,
            grant: c.id()?,
            session: c.id()?,
            generation: c.u64()?,
            right: c.u8()?,
        };
        c.end()?;
        if fields.encode(pin)? != raw[..CAP_BODY] {
            return Err(Error::Denied);
        }
        pin.verify_journal_capability(&raw[..CAP_BODY], &raw[CAP_BODY..], m)?;
        Ok(Self {
            raw: Zeroizing::new(raw.to_vec()),
            fields,
        })
    }
}
#[derive(Clone)]
pub struct Credentials {
    pub writer: Capability12,
    pub read: Capability12,
    pub recovery: Capability12,
}
pub(super) struct JournalConfig {
    pub enrollment: Enrollment,
    pub writer: Capability12,
    pub read: Capability12,
    pub recovery: Capability12,
}
impl JournalConfig {
    pub(super) fn create(
        base: &[u8],
        namespace: Id,
        p: &Policy,
        lane: LaneFields,
        signer: &ServiceSigner,
        m: &Metrics,
    ) -> Result<Self> {
        lane.validate()?;
        let enrollment = Enrollment {
            pin: signer.pin.clone(),
            namespace,
            account: p.account,
            policy: p.id,
            lane,
            base_digest: journal_hash(3, base, m),
        };
        let cap = |right, grant, session, generation| {
            signer.journal_capability(CapabilityFields {
                namespace,
                account: p.account,
                policy: p.id,
                lane: enrollment.lane.lane,
                config: enrollment.lane.config,
                grant,
                session,
                generation,
                right,
            })
        };
        Ok(Self {
            writer: cap(
                WRITER,
                enrollment.lane.writer_grant,
                enrollment.lane.writer_session,
                enrollment.lane.writer_generation,
            )?,
            read: cap(READ, enrollment.lane.read_grant, [0; 32], 0)?,
            recovery: cap(RECOVERY, enrollment.lane.recovery_grant, [0; 32], 0)?,
            enrollment,
        })
    }
    pub(super) fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(self.enrollment.encode());
        for c in [&self.writer, &self.read, &self.recovery] {
            v.extend_from_slice(c.bytes());
        }
        v
    }
    pub(super) fn parse(
        raw: &[u8],
        base: &[u8],
        namespace: Id,
        p: &Policy,
        signer: &ServiceSigner,
        m: &Metrics,
    ) -> Result<Self> {
        if raw.len() != 444 + 3 * CAP_LEN12 {
            return Err(Error::IntegrityFailure);
        }
        let enrollment = Enrollment::parse(&raw[..444], &signer.pin, m)?;
        if enrollment.namespace != namespace
            || enrollment.account != p.account
            || enrollment.policy != p.id
            || enrollment.base_digest != journal_hash(3, base, m)
        {
            return Err(Error::IntegrityFailure);
        }
        let writer = Capability12::parse(&raw[444..444 + CAP_LEN12], &signer.pin, m)?;
        let read = Capability12::parse(&raw[444 + CAP_LEN12..444 + 2 * CAP_LEN12], &signer.pin, m)?;
        let recovery = Capability12::parse(&raw[444 + 2 * CAP_LEN12..], &signer.pin, m)?;
        let out = Self {
            enrollment,
            writer,
            read,
            recovery,
        };
        let e = &out.enrollment;
        for (cap, right, grant, session, generation) in [
            (
                &out.writer,
                WRITER,
                e.lane.writer_grant,
                e.lane.writer_session,
                e.lane.writer_generation,
            ),
            (&out.read, READ, e.lane.read_grant, [0; 32], 0),
            (&out.recovery, RECOVERY, e.lane.recovery_grant, [0; 32], 0),
        ] {
            if !cap.fields.enrolled(e)
                || cap.fields.right != right
                || cap.fields.grant != grant
                || cap.fields.session != session
                || cap.fields.generation != generation
            {
                return Err(Error::IntegrityFailure);
            }
        }
        Ok(out)
    }
}
pub(super) fn wrap_config(base: &[u8], section: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if !base.starts_with(b"PNDRS11N\x01") {
        return Err(Error::Invalid);
    }
    let mut v = Zeroizing::new(b"PNDRJ12F\x01".to_vec());
    for b in [base, section] {
        v.extend_from_slice(&(b.len() as u32).to_be_bytes());
        v.extend_from_slice(b);
    }
    if v.len() > MAX_CONFIG12 {
        return Err(Error::Invalid);
    }
    Ok(v)
}
pub(super) fn config_sections(raw: &[u8]) -> Result<(&[u8], &[u8])> {
    if raw.len() > MAX_CONFIG12 || !raw.starts_with(b"PNDRJ12F\x01") {
        return Err(Error::IntegrityFailure);
    }
    let mut c = Cursor::new(&raw[9..]);
    let n = c.u32()?;
    if n > catalog::MAX_CONFIG {
        return Err(Error::IntegrityFailure);
    }
    let base = c.take(n)?;
    let n = c.u32()?;
    if n != 444 + 3 * CAP_LEN12 {
        return Err(Error::IntegrityFailure);
    }
    let section = c.take(n)?;
    c.end()?;
    Ok((base, section))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Expected {
    pub revision: u64,
    pub cut: Id,
    pub selected: Id,
    pub generation: u64,
    pub session: Id,
}
impl Expected {
    pub(super) fn encode(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self.revision.to_be_bytes());
        v.extend_from_slice(&self.cut);
        v.extend_from_slice(&self.selected);
        v.extend_from_slice(&self.generation.to_be_bytes());
        v.extend_from_slice(&self.session);
    }
    fn read(c: &mut Cursor<'_>) -> Result<Self> {
        Ok(Self {
            revision: c.u64()?,
            cut: c.id()?,
            selected: c.id()?,
            generation: c.u64()?,
            session: c.id()?,
        })
    }
}
#[derive(Clone, Copy)]
pub struct Floor {
    pub revision: u64,
    pub cut: Id,
}
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ProtectionRef {
    pub grant: Id,
    pub request: Id,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Entry {
    pub id: Id,
    pub parent: Id,
    pub root: Association,
    pub protections: Vec<ProtectionRef>,
}
impl Entry {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.id == [0; 32]
            || self.id == self.parent
            || !(1..=4).contains(&self.protections.len())
            || self.protections.windows(2).any(|w| w[0] >= w[1])
            || self.root.length == 0
            || self.root.length as usize > MAX_OBJECT
            || self.root.generation == 0
        {
            return Err(Error::Invalid);
        }
        let mut v = Vec::new();
        v.extend_from_slice(&self.id);
        v.extend_from_slice(&self.parent);
        self.root.encode(&mut v);
        v.push(self.protections.len() as u8);
        for r in &self.protections {
            v.extend_from_slice(&r.grant);
            v.extend_from_slice(&r.request);
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > 461 {
            return Err(Error::Invalid);
        }
        let mut c = Cursor::new(raw);
        let id = c.id()?;
        let parent = c.id()?;
        let root = Association {
            object: c.id()?,
            length: c.u32()?.try_into().map_err(|_| Error::Invalid)?,
            digest: c.id()?,
            grant: c.id()?,
            generation: c.u64()?,
            request: c.id()?,
        };
        let n = c.u8()? as usize;
        if !(1..=4).contains(&n) {
            return Err(Error::Invalid);
        }
        let mut protections = Vec::with_capacity(n);
        for _ in 0..n {
            protections.push(ProtectionRef {
                grant: c.id()?,
                request: c.id()?,
            });
        }
        c.end()?;
        let out = Self {
            id,
            parent,
            root,
            protections,
        };
        if out.encode() != Ok(raw.to_vec()) {
            return Err(Error::Invalid);
        }
        Ok(out)
    }
}
#[derive(Clone)]
pub struct RecordFields {
    pub enrollment: Id,
    pub kind: u8,
    pub revision: u64,
    pub previous: Id,
    pub request: Id,
    pub actor: Id,
    pub selected: Id,
    pub generation: u64,
    pub session: Id,
    pub payload: Vec<u8>,
}
impl RecordFields {
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        if !matches!(self.kind, PREPARE | SELECT | FENCE)
            || self.revision == 0
            || self.generation == 0
            || self.session == [0; 32]
        {
            return Err(Error::Invalid);
        }
        match self.kind {
            PREPARE => {
                Entry::parse(&self.payload)?;
            }
            SELECT if self.payload.len() == 32 => (),
            FENCE if self.payload.len() == 64 => (),
            _ => return Err(Error::Invalid),
        }
        let mut v = b"PNDRJ12A\x01".to_vec();
        v.push(self.kind);
        v.extend_from_slice(&self.enrollment);
        v.extend_from_slice(&self.revision.to_be_bytes());
        for id in [&self.previous, &self.request, &self.actor, &self.selected] {
            v.extend_from_slice(id);
        }
        v.extend_from_slice(&self.generation.to_be_bytes());
        v.extend_from_slice(&self.session);
        v.extend_from_slice(&(self.payload.len() as u16).to_be_bytes());
        v.extend_from_slice(&self.payload);
        if v.len() + 64
            > if self.kind == SELECT {
                MAX_SELECT_RECORD
            } else {
                MAX_RECORD
            }
        {
            return Err(Error::Invalid);
        }
        Ok(v)
    }
}
/// Classes: LOCAL_JOURNAL_PREPARED, LOCAL_JOURNAL_SELECTED, LOCAL_WRITER_FENCED.
#[derive(Clone)]
pub struct SignedReceipt {
    raw: Vec<u8>,
    fields: RecordFields,
}
impl SignedReceipt {
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn fields(&self) -> &RecordFields {
        &self.fields
    }
    pub(crate) fn parse(raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() < 284 || raw.len() > MAX_RECORD || &raw[..9] != b"PNDRJ12A\x01" {
            return Err(Error::Invalid);
        }
        let end = raw.len() - 64;
        let mut c = Cursor::new(&raw[9..end]);
        let kind = c.u8()?;
        let enrollment = c.id()?;
        let revision = c.u64()?;
        let previous = c.id()?;
        let request = c.id()?;
        let actor = c.id()?;
        let selected = c.id()?;
        let generation = c.u64()?;
        let session = c.id()?;
        let n = u16::from_be_bytes(c.take(2)?.try_into().unwrap()) as usize;
        if n > 461 {
            return Err(Error::Invalid);
        }
        let payload = c.take(n)?.to_vec();
        c.end()?;
        let fields = RecordFields {
            enrollment,
            kind,
            revision,
            previous,
            request,
            actor,
            selected,
            generation,
            session,
            payload,
        };
        if fields.encode() != Ok(raw[..end].to_vec()) {
            return Err(Error::Invalid);
        }
        pin.verify_journal_receipt(&raw[..end], &raw[end..], m)?;
        Ok(Self {
            raw: raw.to_vec(),
            fields,
        })
    }
    pub fn verify(raw: &[u8], e: &Enrollment, kind: u8, m: &Metrics) -> Result<Self> {
        let out = Self::parse(raw, &e.pin, m)?;
        if out.fields.enrollment != e.identity(m) || out.fields.kind != kind {
            return Err(Error::Denied);
        }
        Ok(out)
    }
    /// Class authentication alone does not prove that this is the caller's operation.
    /// Bind the separately retained request, predecessor, actor, and exact intent.
    pub fn verify_intent(
        raw: &[u8],
        e: &Enrollment,
        kind: u8,
        request: &Id,
        expected: &Expected,
        actor: &Id,
        payload: &[u8],
        m: &Metrics,
    ) -> Result<Self> {
        let out = Self::verify(raw, e, kind, m)?;
        let f = &out.fields;
        if f.request != *request
            || f.revision
                != expected
                    .revision
                    .checked_add(1)
                    .ok_or(Error::IntegrityFailure)?
            || f.previous != expected.cut
            || f.selected != expected.selected
            || f.generation != expected.generation
            || f.session != expected.session
            || f.actor != *actor
            || f.payload != payload
        {
            return Err(Error::Denied);
        }
        if kind == PREPARE && Entry::parse(payload)?.parent != expected.selected {
            return Err(Error::Denied);
        }
        if kind == FENCE
            && (payload[..32] == expected.session
                || payload[..32] == [0; 32]
                || expected.generation.checked_add(1).is_none())
        {
            return Err(Error::Denied);
        }
        Ok(out)
    }
    pub fn expected_after(&self, m: &Metrics) -> Result<Expected> {
        let f = &self.fields;
        let mut e = Expected {
            revision: f.revision,
            cut: journal_hash(2, self.bytes(), m),
            selected: f.selected,
            generation: f.generation,
            session: f.session,
        };
        if f.kind == SELECT {
            e.selected = f.payload[..].try_into().map_err(|_| Error::Invalid)?;
        }
        if f.kind == FENCE {
            e.generation = e.generation.checked_add(1).ok_or(Error::IntegrityFailure)?;
            e.session = f.payload[..32].try_into().unwrap();
        }
        Ok(e)
    }
}
struct Replay {
    expected: Expected,
    grant: Id,
    prepares: u8,
    selections: u8,
    fences: u8,
    entries: BTreeMap<Id, Entry>,
    selected_entries: BTreeSet<Id>,
    operations: BTreeSet<(Id, Id)>,
    writer_grants: BTreeSet<Id>,
}
impl Replay {
    fn new(e: &Enrollment, m: &Metrics) -> Self {
        Self {
            expected: e.initial(m),
            grant: e.lane.writer_grant,
            prepares: 0,
            selections: 0,
            fences: 0,
            entries: BTreeMap::new(),
            selected_entries: BTreeSet::new(),
            operations: BTreeSet::new(),
            writer_grants: BTreeSet::from([e.lane.writer_grant]),
        }
    }
    fn accept(&mut self, r: &SignedReceipt, e: &Enrollment, m: &Metrics) -> Result<()> {
        let f = &r.fields;
        if f.enrollment != e.identity(m)
            || f.revision
                != self
                    .expected
                    .revision
                    .checked_add(1)
                    .ok_or(Error::IntegrityFailure)?
            || f.previous != self.expected.cut
            || f.selected != self.expected.selected
            || f.generation != self.expected.generation
            || f.session != self.expected.session
            || !self.operations.insert((f.actor, f.request))
        {
            return Err(Error::IntegrityFailure);
        }
        match f.kind {
            PREPARE => {
                if f.actor != self.grant {
                    return Err(Error::IntegrityFailure);
                }
                let entry = Entry::parse(&f.payload)?;
                if entry.parent != self.expected.selected
                    || self.entries.insert(entry.id, entry).is_some()
                {
                    return Err(Error::IntegrityFailure);
                }
                self.prepares = self
                    .prepares
                    .checked_add(1)
                    .ok_or(Error::IntegrityFailure)?;
            }
            SELECT => {
                if f.actor != self.grant {
                    return Err(Error::IntegrityFailure);
                }
                let id: Id = f.payload[..]
                    .try_into()
                    .map_err(|_| Error::IntegrityFailure)?;
                let entry = self.entries.get(&id).ok_or(Error::IntegrityFailure)?;
                if entry.parent != self.expected.selected || !self.selected_entries.insert(id) {
                    return Err(Error::IntegrityFailure);
                }
                self.expected.selected = id;
                self.selections = self
                    .selections
                    .checked_add(1)
                    .ok_or(Error::IntegrityFailure)?;
            }
            FENCE => {
                if f.actor != e.lane.recovery_grant {
                    return Err(Error::IntegrityFailure);
                }
                let session: Id = f.payload[..32].try_into().unwrap();
                let grant: Id = f.payload[32..].try_into().unwrap();
                if session == self.expected.session
                    || session == [0; 32]
                    || grant == self.grant
                    || grant == e.lane.writer_grant
                    || grant == e.lane.read_grant
                    || grant == e.lane.recovery_grant
                    || !self.writer_grants.insert(grant)
                {
                    return Err(Error::IntegrityFailure);
                }
                self.expected.generation = self
                    .expected
                    .generation
                    .checked_add(1)
                    .ok_or(Error::IntegrityFailure)?;
                self.expected.session = session;
                self.grant = grant;
                self.fences = self.fences.checked_add(1).ok_or(Error::IntegrityFailure)?;
            }
            _ => return Err(Error::IntegrityFailure),
        }
        if self.prepares > MAX_PREPARES
            || self.selections > MAX_SELECTIONS
            || self.selections > self.prepares
            || self.fences > MAX_FENCES
        {
            return Err(Error::IntegrityFailure);
        }
        self.expected.revision = f.revision;
        self.expected.cut = journal_hash(2, r.bytes(), m);
        Ok(())
    }
}
#[derive(Clone)]
pub struct ObservationFields {
    pub enrollment: Enrollment,
    pub challenge: Id,
    pub expected: Expected,
    pub current_grant: Id,
    pub prepares: u8,
    pub selections: u8,
    pub fences: u8,
    pub records: Vec<Vec<u8>>,
}
impl ObservationFields {
    pub(crate) fn encode(&self, m: &Metrics) -> Result<Vec<u8>> {
        if self.records.len() > MAX_MUTATIONS as usize {
            return Err(Error::Invalid);
        }
        let size = self.records.iter().try_fold(0usize, |n, r| {
            if r.len() > MAX_RECORD {
                Err(Error::Invalid)
            } else {
                n.checked_add(2 + r.len()).ok_or(Error::Invalid)
            }
        })?;
        let fixed = 9 + 32 + 32 + 112 + 32 + 4;
        if fixed + size + 64 > MAX_CUT {
            return Err(Error::Invalid);
        }
        let mut v = Vec::with_capacity(fixed + size + 64);
        v.extend_from_slice(b"PNDRJ12O\x01");
        v.extend_from_slice(&self.enrollment.identity(m));
        v.extend_from_slice(&self.challenge);
        self.expected.encode(&mut v);
        v.extend_from_slice(&self.current_grant);
        v.extend_from_slice(&[
            self.prepares,
            self.selections,
            self.fences,
            self.records.len() as u8,
        ]);
        for r in &self.records {
            v.extend_from_slice(&(r.len() as u16).to_be_bytes());
            v.extend_from_slice(r);
        }
        Ok(v)
    }
}
/// LOCAL_JOURNAL_OBSERVATION. Complete ordered history; never global authority.
#[derive(Clone)]
pub struct Observation {
    raw: Vec<u8>,
    fields: ObservationFields,
}
impl Observation {
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn fields(&self) -> &ObservationFields {
        &self.fields
    }
    pub fn expected(&self) -> Expected {
        self.fields.expected
    }
    pub fn records(&self) -> &[Vec<u8>] {
        &self.fields.records
    }
    pub fn prepares(&self) -> u8 {
        self.fields.prepares
    }
    pub fn selections(&self) -> u8 {
        self.fields.selections
    }
    pub fn fences(&self) -> u8 {
        self.fields.fences
    }
    pub fn writer_grant(&self) -> Id {
        self.fields.current_grant
    }
    pub fn entries(&self) -> Result<Vec<Entry>> {
        self.fields
            .records
            .iter()
            .filter_map(|r| {
                if r.get(9) == Some(&PREPARE) {
                    Some(
                        r.get(220..r.len().saturating_sub(64))
                            .ok_or(Error::Invalid)
                            .and_then(Entry::parse),
                    )
                } else {
                    None
                }
            })
            .collect()
    }

    pub fn floor(&self) -> Floor {
        Floor {
            revision: self.fields.expected.revision,
            cut: self.fields.expected.cut,
        }
    }
    pub(crate) fn parse(raw: &[u8], e: &Enrollment, m: &Metrics) -> Result<Self> {
        if raw.len() < 285 || raw.len() > MAX_CUT || &raw[..9] != b"PNDRJ12O\x01" {
            return Err(Error::Invalid);
        }
        let end = raw.len() - 64;
        let mut c = Cursor::new(&raw[9..end]);
        if c.id()? != e.identity(m) {
            return Err(Error::Denied);
        }
        let challenge = c.id()?;
        let expected = Expected::read(&mut c)?;
        let current_grant = c.id()?;
        let prepares = c.u8()?;
        let selections = c.u8()?;
        let fences = c.u8()?;
        let n = c.u8()? as usize;
        if n > MAX_MUTATIONS as usize {
            return Err(Error::Invalid);
        }
        let mut records = Vec::with_capacity(n);
        for _ in 0..n {
            let len = u16::from_be_bytes(c.take(2)?.try_into().unwrap()) as usize;
            if len > MAX_RECORD {
                return Err(Error::Invalid);
            }
            records.push(c.take(len)?.to_vec());
        }
        c.end()?;
        pin_verify_observation(&e.pin, &raw[..end], &raw[end..], m)?;
        let fields = ObservationFields {
            enrollment: e.clone(),
            challenge,
            expected,
            current_grant,
            prepares,
            selections,
            fences,
            records,
        };
        if fields.encode(m)? != raw[..end] {
            return Err(Error::Invalid);
        }
        Ok(Self {
            raw: raw.to_vec(),
            fields,
        })
    }
    pub fn verify(
        raw: &[u8],
        e: &Enrollment,
        challenge: &Id,
        floor: Option<Floor>,
        m: &Metrics,
    ) -> Result<Self> {
        let out = Self::parse(raw, e, m)?;
        if out.fields.challenge != *challenge {
            return Err(Error::Denied);
        }
        let mut replay = Replay::new(e, m);
        let mut floor_seen = floor.is_none();
        if let Some(f) = floor {
            if f.revision == 0 {
                if f.cut != replay.expected.cut {
                    return Err(Error::ImmutableConflict);
                }
                floor_seen = true;
            }
        }
        for bytes in &out.fields.records {
            let r = SignedReceipt::parse(bytes, &e.pin, m)?;
            replay.accept(&r, e, m)?;
            if let Some(f) = floor {
                if f.revision == replay.expected.revision {
                    if f.cut != replay.expected.cut {
                        return Err(Error::ImmutableConflict);
                    }
                    floor_seen = true;
                }
            }
        }
        if !floor_seen {
            return Err(Error::ImmutableConflict);
        }
        if replay.expected != out.fields.expected
            || replay.grant != out.fields.current_grant
            || replay.prepares != out.fields.prepares
            || replay.selections != out.fields.selections
            || replay.fences != out.fields.fences
        {
            return Err(Error::IntegrityFailure);
        }
        Ok(out)
    }
}
fn pin_verify_observation(pin: &Pin, body: &[u8], sig: &[u8], m: &Metrics) -> Result<()> {
    pin.verify_journal_observation(body, sig, m)
}
pub struct FenceResult {
    pub receipt: SignedReceipt,
    pub writer: Capability12,
}
impl FenceResult {
    /// Return a usable replacement only after authenticating the saved caller intent.
    /// The receipt binds the old writer tuple; the credential binds the requested new one.
    pub fn verify_intent(
        raw: &[u8],
        e: &Enrollment,
        request: &Id,
        expected: &Expected,
        actor: &Id,
        session: &Id,
        grant: &Id,
        m: &Metrics,
    ) -> Result<Self> {
        let out = Self::parse(raw, e, m)?;
        let mut payload = session.to_vec();
        payload.extend_from_slice(grant);
        SignedReceipt::verify_intent(
            out.receipt.bytes(),
            e,
            FENCE,
            request,
            expected,
            actor,
            &payload,
            m,
        )?;
        let generation = expected
            .generation
            .checked_add(1)
            .ok_or(Error::IntegrityFailure)?;
        let w = out.writer.fields();
        let after = out.receipt.expected_after(m)?;
        if !w.enrolled(e)
            || w.right != WRITER
            || w.generation != generation
            || w.session != *session
            || w.grant != *grant
            || after.revision
                != expected
                    .revision
                    .checked_add(1)
                    .ok_or(Error::IntegrityFailure)?
            || after.selected != expected.selected
            || after.generation != generation
            || after.session != *session
        {
            return Err(Error::Denied);
        }
        Ok(out)
    }
    pub fn parse(raw: &[u8], e: &Enrollment, m: &Metrics) -> Result<Self> {
        if raw.len() < 2 + CAP_LEN12 || raw.len() > 2 + MAX_RECORD + CAP_LEN12 {
            return Err(Error::Invalid);
        }
        let n = u16::from_be_bytes(raw[..2].try_into().unwrap()) as usize;
        if n > MAX_RECORD || raw.len() != 2 + n + CAP_LEN12 {
            return Err(Error::Invalid);
        }
        let receipt = SignedReceipt::verify(&raw[2..2 + n], e, FENCE, m)?;
        let writer = Capability12::parse(&raw[2 + n..], &e.pin, m)?;
        let f = receipt.fields();
        let w = writer.fields();
        if !w.enrolled(e)
            || w.right != WRITER
            || w.generation != f.generation.checked_add(1).ok_or(Error::IntegrityFailure)?
            || w.session != f.payload[..32]
            || w.grant != f.payload[32..]
        {
            return Err(Error::Denied);
        }
        Ok(Self { receipt, writer })
    }
    fn encode(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new((self.receipt.bytes().len() as u16).to_be_bytes().to_vec());
        v.extend_from_slice(self.receipt.bytes());
        v.extend_from_slice(self.writer.bytes());
        v
    }
}
pub struct Header12 {
    pub op: u8,
    pub capability: Capability12,
    pub query: Id,
    pub length: usize,
}
impl Header12 {
    pub fn parse(declared: usize, raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() != HEADER
            || &raw[..9] != b"PNDRJ12Q\x01"
            || !matches!(raw[9], PREPARE | SELECT | OBSERVE | FENCE)
            || declared.checked_add(4).is_none_or(|n| n > MAX_WIRE)
        {
            return Err(Error::Invalid);
        }
        let length = u32::from_be_bytes(raw[412..416].try_into().unwrap()) as usize;
        if length > MAX_BODY
            || HEADER.checked_add(length) != Some(declared)
            || (raw[9] == OBSERVE && length != 0)
            || (raw[9] == SELECT && length != 144)
            || (raw[9] == FENCE && length != 176)
            || (raw[9] == PREPARE && !(381..=573).contains(&length))
        {
            return Err(Error::Invalid);
        }
        let capability = Capability12::parse(&raw[10..380], pin, m)?;
        if !matches!(
            (raw[9], capability.fields.right),
            (PREPARE | SELECT, WRITER) | (OBSERVE, READ | WRITER | RECOVERY) | (FENCE, RECOVERY)
        ) {
            return Err(Error::Denied);
        }
        Ok(Self {
            op: raw[9],
            capability,
            query: raw[380..412].try_into().unwrap(),
            length,
        })
    }
}
pub fn prepare_body(expected: &Expected, entry: &Entry) -> Result<Vec<u8>> {
    let mut v = Vec::new();
    expected.encode(&mut v);
    v.extend_from_slice(&entry.encode()?);
    Ok(v)
}
pub fn select_body(expected: &Expected, entry: Id) -> Vec<u8> {
    let mut v = Vec::new();
    expected.encode(&mut v);
    v.extend_from_slice(&entry);
    v
}
pub fn fence_body(expected: &Expected, session: Id, grant: Id) -> Vec<u8> {
    let mut v = Vec::new();
    expected.encode(&mut v);
    v.extend_from_slice(&session);
    v.extend_from_slice(&grant);
    v
}
pub fn request(op: u8, cap: &Capability12, query: Id, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if body.len() > MAX_BODY
        || !matches!(
            (op, cap.fields.right),
            (PREPARE | SELECT, WRITER) | (OBSERVE, READ | WRITER | RECOVERY) | (FENCE, RECOVERY)
        )
    {
        return Err(Error::Invalid);
    }
    match op {
        PREPARE if (381..=573).contains(&body.len()) => {
            Entry::parse(&body[112..])?;
        }
        SELECT if body.len() == 144 => (),
        OBSERVE if body.is_empty() => (),
        FENCE if body.len() == 176 => (),
        _ => return Err(Error::Invalid),
    }
    let mut v = Zeroizing::new(((HEADER + body.len()) as u32).to_be_bytes().to_vec());
    v.extend_from_slice(b"PNDRJ12Q\x01");
    v.push(op);
    v.extend_from_slice(cap.bytes());
    v.extend_from_slice(&query);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    Ok(v)
}
pub(crate) fn response(op: u8, query: &Id, value: Result<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(vec![0; 4]);
    v.extend_from_slice(b"PNDRJ12R\x01");
    v.push(op);
    match value {
        Ok(b) if b.len() + 47 <= MAX_WIRE => {
            v.push(0);
            v.extend_from_slice(query);
            v.extend_from_slice(&b);
        }
        Ok(_) => {
            v.push(Error::Invalid as u8);
            v.extend_from_slice(query);
        }
        Err(e) => {
            v.push(e as u8);
            v.extend_from_slice(query);
        }
    }
    let n = (v.len() - 4) as u32;
    v[..4].copy_from_slice(&n.to_be_bytes());
    v
}
pub fn response_body<'a>(raw: &'a [u8], op: u8, query: &Id) -> Result<&'a [u8]> {
    if raw.len() < 47
        || raw.len() > MAX_WIRE
        || u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize != raw.len() - 4
        || &raw[4..13] != b"PNDRJ12R\x01"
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
fn record_key(revision: u64) -> Vec<u8> {
    let mut k = b"e\x01".to_vec();
    k.extend_from_slice(&revision.to_be_bytes());
    k
}
fn retry_key(grant: &Id, query: &Id) -> Vec<u8> {
    key(b'r', &[grant, query])
}
fn state_bytes(replay: &Replay) -> Vec<u8> {
    let mut v = Vec::new();
    replay.expected.encode(&mut v);
    v.extend_from_slice(&replay.grant);
    v.extend_from_slice(&[replay.prepares, replay.selections, replay.fences]);
    v
}

impl Store {
    pub fn provision_journal(
        root: &Path,
        network: Id,
        namespace: Id,
        limits: Limits,
        grants: Vec<Grant>,
        policy: Policy,
        permissions: Vec<PermissionFields>,
        discover: DiscoverFields,
        catalog_reserved: u64,
        lane: LaneFields,
        metrics: Arc<Metrics>,
    ) -> Result<(FundedProvisioned, Enrollment, Credentials)> {
        Self::provision_journal_service(
            root,
            network,
            namespace,
            limits,
            grants,
            policy,
            permissions,
            discover,
            catalog_reserved,
            lane,
            None,
            metrics,
        )
    }
    /// Scoped original service provisioning for a second independent owner
    /// namespace hosted by the SAME service actor. There is no wire enrollment.
    pub fn provision_journal_service(
        root: &Path,
        network: Id,
        namespace: Id,
        limits: Limits,
        grants: Vec<Grant>,
        policy: Policy,
        permissions: Vec<PermissionFields>,
        discover: DiscoverFields,
        catalog_reserved: u64,
        lane: LaneFields,
        service_seed: Option<&[u8; 32]>,
        metrics: Arc<Metrics>,
    ) -> Result<(FundedProvisioned, Enrollment, Credentials)> {
        let (legacy, f) = Self::provision_inner_all(
            root,
            network,
            namespace,
            limits,
            grants,
            Some((policy, permissions)),
            Some((discover, catalog_reserved)),
            Some(lane),
            service_seed,
            metrics.clone(),
        )?;
        let f = f.ok_or(Error::IntegrityFailure)?;
        let s = Self::open(root, metrics)?;
        let j = s.jc()?;
        let enrollment = j.enrollment.clone();
        let credentials = Credentials {
            writer: j.writer.clone(),
            read: j.read.clone(),
            recovery: j.recovery.clone(),
        };
        Ok((
            FundedProvisioned {
                legacy,
                permissions: f.permissions,
                policy: f.policy,
            },
            enrollment,
            credentials,
        ))
    }
    fn jc(&self) -> Result<&JournalConfig> {
        self.config.journal.as_ref().ok_or(Error::Denied)
    }
    pub fn enrollment12(&self) -> Result<Enrollment> {
        Ok(self.jc()?.enrollment.clone())
    }
    pub(super) fn journal_initial(
        config: &JournalConfig,
        m: &Metrics,
        b: &mut WriteBatch,
    ) -> Result<()> {
        b.put(STATE, state_bytes(&Replay::new(&config.enrollment, m)));
        b.put(REGISTRY, config.writer.bytes());
        Ok(())
    }
    pub(super) fn journal_key(&self, k: &[u8], v: &[u8]) -> bool {
        self.config.journal.is_some()
            && ((k == STATE && v.len() == 147)
                || (k == REGISTRY && v.len() == CAP_LEN12)
                || (k.len() == 10 && k.starts_with(b"e\x01") && v.len() <= MAX_RECORD)
                || (k.len() == 66
                    && k.starts_with(b"r\x01")
                    && v.len() <= HEADER + MAX_BODY + 2 + MAX_RECORD + CAP_LEN12 + 4))
    }
    pub(super) fn journal_records(&self) -> Result<Vec<Vec<u8>>> {
        let mut it = self.db.raw_iterator();
        it.seek(b"e\x01");
        let mut out = Vec::new();
        let mut size = 0usize;
        while it.valid() && it.key().is_some_and(|k| k.starts_with(b"e\x01")) {
            if out.len() >= MAX_MUTATIONS as usize {
                return Err(Error::IntegrityFailure);
            }
            let k = it.key().ok_or(Error::IntegrityFailure)?;
            let v = it.value().ok_or(Error::IntegrityFailure)?;
            if k != record_key((out.len() + 1) as u64) || v.len() > MAX_RECORD {
                return Err(Error::IntegrityFailure);
            }
            size = size
                .checked_add(v.len() + 2)
                .ok_or(Error::IntegrityFailure)?;
            if size + 285 > MAX_CUT {
                return Err(Error::IntegrityFailure);
            }
            out.push(v.to_vec());
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        Ok(out)
    }
    fn journal_replay(&self) -> Result<(Replay, Vec<Vec<u8>>)> {
        let e = &self.jc()?.enrollment;
        let mut replay = Replay::new(e, &self.metrics);
        let records = self.journal_records()?;
        for bytes in &records {
            let r = SignedReceipt::parse(bytes, &self.signer.pin, &self.metrics)
                .map_err(|_| Error::IntegrityFailure)?;
            replay
                .accept(&r, e, &self.metrics)
                .map_err(|_| Error::IntegrityFailure)?;
        }
        if self.required(STATE, 147)? != state_bytes(&replay) {
            return Err(Error::IntegrityFailure);
        }
        let cap = Capability12::parse(
            &self.required(REGISTRY, CAP_LEN12)?,
            &self.signer.pin,
            &self.metrics,
        )
        .map_err(|_| Error::IntegrityFailure)?;
        if !cap.fields.enrolled(e) || cap.fields.right != WRITER {
            return Err(Error::IntegrityFailure);
        }
        if self.publication_original_enrolled()? {
            self.publication_check_original_writer(&cap)?;
        } else if cap.fields.grant != replay.grant
            || cap.fields.session != replay.expected.session
            || cap.fields.generation != replay.expected.generation
        {
            return Err(Error::IntegrityFailure);
        }
        Ok((replay, records))
    }
    pub(super) fn journal_audit(&self) -> Result<()> {
        if self.config.journal.is_none() {
            return Ok(());
        }
        let (replay, records) = self.journal_replay()?;
        let e = &self.jc()?.enrollment;
        let mut expected = BTreeSet::new();
        for bytes in &records {
            let r = SignedReceipt::parse(bytes, &e.pin, &self.metrics)?;
            let f = &r.fields;
            let k = retry_key(&f.actor, &f.request);
            expected.insert(k.clone());
            let raw = self.required(&k, 4096)?;
            let (request, result) = parse_retry(&raw)?;
            if request.len() < HEADER || &request[..9] != b"PNDRJ12Q\x01" {
                return Err(Error::IntegrityFailure);
            }
            let h = Header12::parse(request.len(), &request[..HEADER], &e.pin, &self.metrics)
                .map_err(|_| Error::IntegrityFailure)?;
            if h.query != f.request
                || h.capability.fields.grant != f.actor
                || h.op != f.kind
                || !h.capability.fields.enrolled(e)
                || (f.kind != FENCE
                    && (h.capability.fields.generation != f.generation
                        || h.capability.fields.session != f.session))
                || (f.kind == FENCE && h.capability.bytes() != self.jc()?.recovery.bytes())
            {
                return Err(Error::IntegrityFailure);
            }
            let mut c = Cursor::new(&request[HEADER..]);
            let x = Expected::read(&mut c)?;
            if x.revision.checked_add(1) != Some(f.revision)
                || x.cut != f.previous
                || x.selected != f.selected
                || x.generation != f.generation
                || x.session != f.session
                || c.take(request.len() - HEADER - 112)? != f.payload
            {
                return Err(Error::IntegrityFailure);
            }
            c.end()?;
            if f.kind == FENCE {
                let out = FenceResult::parse(result, e, &self.metrics)?;
                if out.receipt.bytes() != bytes {
                    return Err(Error::IntegrityFailure);
                }
            } else if result != bytes {
                return Err(Error::IntegrityFailure);
            }
            if f.kind == PREPARE {
                self.validate_journal_entry(&Entry::parse(&f.payload)?, false)
                    .map_err(|_| Error::IntegrityFailure)?;
            }
        }
        let mut it = self.db.raw_iterator();
        it.seek(b"r\x01");
        let mut found = BTreeSet::new();
        while it.valid() && it.key().is_some_and(|k| k.starts_with(b"r\x01")) {
            found.insert(it.key().ok_or(Error::IntegrityFailure)?.to_vec());
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        if found != expected || records.len() as u64 != replay.expected.revision {
            return Err(Error::IntegrityFailure);
        }
        Ok(())
    }
    pub fn authorize12(&self, cap: &Capability12) -> Result<()> {
        let j = self.jc()?;
        if !cap.fields.enrolled(&j.enrollment) {
            return Err(Error::Denied);
        }
        Capability12::parse(cap.bytes(), &self.signer.pin, &self.metrics)?;
        let registered = match cap.fields.right {
            READ => cap.bytes() == j.read.bytes(),
            RECOVERY => cap.bytes() == j.recovery.bytes(),
            WRITER => {
                let key = if self.publication_enrolled()? {
                    self.publication_registry_key()?
                } else {
                    REGISTRY.to_vec()
                };
                self.guarded(self.read(&key, CAP_LEN12))?
                    .is_some_and(|raw| raw == cap.bytes())
            }
            _ => false,
        };
        if !registered {
            return Err(Error::Denied);
        }
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        Ok(())
    }
    fn validate_journal_entry(&self, entry: &Entry, current: bool) -> Result<()> {
        let j = self.jc()?;
        let (r, _) = self.association(&entry.root.object)?;
        if Association::from_receipt(&r) != entry.root {
            return Err(Error::ImmutableConflict);
        }
        let mut root_member = false;
        for set in &entry.protections {
            let retained = self.retained_protection(&set.grant, &set.request, current)?;
            let f = retained.fields();
            if f.namespace != j.enrollment.namespace
                || f.account != j.enrollment.account
                || f.policy != j.enrollment.policy
                || f.original_grant != set.grant
                || f.original_request != set.request
            {
                return Err(Error::Denied);
            }
            if f.members.contains(&entry.root) {
                root_member = true;
            }
        }
        if !root_member {
            return Err(Error::Denied);
        }
        Ok(())
    }
    pub fn handle12(&self, h: &Header12, body: &[u8]) -> Result<Vec<u8>> {
        self.authorize12(&h.capability)?;
        if body.len() != h.length || body.len() > MAX_BODY {
            return Err(Error::Invalid);
        }
        if !matches!(
            (h.op, h.capability.fields.right),
            (PREPARE | SELECT, WRITER) | (OBSERVE, READ | WRITER | RECOVERY) | (FENCE, RECOVERY)
        ) {
            return Err(Error::Denied);
        }
        match h.op {
            PREPARE if (381..=573).contains(&body.len()) => (),
            SELECT if body.len() == 144 => (),
            OBSERVE if body.is_empty() => (),
            FENCE if body.len() == 176 => (),
            _ => return Err(Error::Invalid),
        }
        #[cfg(test)]
        if h.op == PREPARE {
            if let Some(hook) = &self.hook {
                hook(super::super::Stage::BeforeJournalWork)?;
            }
        }
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        // Authentication is deliberately repeated under the shared mutation lock.
        self.authorize12(&h.capability)?;
        self.guarded(self.handle12_inner(h, body))
    }
    fn handle12_inner(&self, h: &Header12, body: &[u8]) -> Result<Vec<u8>> {
        self.audit_inner()?;
        if h.op != OBSERVE && self.publication_enrolled()? {
            return Err(Error::Denied);
        }
        let (mut replay, records) = self.journal_replay()?;
        let e = self.jc()?.enrollment.clone();
        if h.op == OBSERVE {
            self.metrics.add(metric::JOURNAL_OBSERVED, 1);
            if !body.is_empty() {
                return Err(Error::Invalid);
            }
            self.barrier()?;
            return Ok(self
                .signer
                .journal_observation(ObservationFields {
                    enrollment: e,
                    challenge: h.query,
                    expected: replay.expected,
                    current_grant: replay.grant,
                    prepares: replay.prepares,
                    selections: replay.selections,
                    fences: replay.fences,
                    records,
                })?
                .bytes()
                .to_vec());
        }
        let req = canonical_request(h, body);
        let rk = retry_key(&h.capability.fields.grant, &h.query);
        if let Some(raw) = self.read(&rk, 4096)? {
            let (saved, out) = parse_retry(&raw)?;
            if saved != *req {
                return Err(Error::ImmutableConflict);
            }
            self.barrier()?;
            if self.required(&rk, 4096)? != raw {
                return Err(Error::PersistenceUncertain);
            }
            self.metrics.add(metric::EXACT_RETRY, 1);
            return Ok(out.to_vec());
        }
        self.migration_check_original_write()?;
        let mut c = Cursor::new(body);
        let expected = Expected::read(&mut c)?;
        if expected != replay.expected {
            return Err(Error::ImmutableConflict);
        }
        let payload = c.take(body.len() - 112)?.to_vec();
        c.end()?;
        match h.op {
            PREPARE => {
                let entry = Entry::parse(&payload)?;
                if entry.parent != expected.selected || replay.entries.contains_key(&entry.id) {
                    return Err(Error::ImmutableConflict);
                }
                if replay.prepares >= MAX_PREPARES {
                    return Err(Error::Busy);
                }
                self.validate_journal_entry(&entry, true)?;
            }
            SELECT => {
                let id: Id = payload[..].try_into().map_err(|_| Error::Invalid)?;
                let entry = replay.entries.get(&id).ok_or(Error::ImmutableConflict)?;
                if entry.parent != expected.selected || replay.selected_entries.contains(&id) {
                    return Err(Error::ImmutableConflict);
                }
                if replay.selections >= MAX_SELECTIONS {
                    return Err(Error::Busy);
                }
                self.validate_journal_entry(entry, true)?;
            }
            FENCE => {
                if replay.fences >= MAX_FENCES {
                    return Err(Error::Busy);
                }
                if payload.len() != 64 {
                    return Err(Error::Invalid);
                }
                let session: Id = payload[..32].try_into().unwrap();
                let grant: Id = payload[32..].try_into().unwrap();
                if session == expected.session
                    || session == [0; 32]
                    || grant == replay.grant
                    || grant == e.lane.writer_grant
                    || grant == e.lane.read_grant
                    || grant == e.lane.recovery_grant
                    || records.iter().any(|r| {
                        SignedReceipt::parse(r, &e.pin, &self.metrics).is_ok_and(|r| {
                            r.fields.kind == FENCE && r.fields.payload[32..] == grant
                        })
                    })
                {
                    return Err(Error::ImmutableConflict);
                }
                expected
                    .generation
                    .checked_add(1)
                    .ok_or(Error::IntegrityFailure)?;
            }
            _ => return Err(Error::Invalid),
        }
        let receipt = self.signer.journal_receipt(RecordFields {
            enrollment: e.identity(&self.metrics),
            kind: h.op,
            revision: expected
                .revision
                .checked_add(1)
                .ok_or(Error::IntegrityFailure)?,
            previous: expected.cut,
            request: h.query,
            actor: h.capability.fields.grant,
            selected: expected.selected,
            generation: expected.generation,
            session: expected.session,
            payload,
        })?;
        replay.accept(&receipt, &e, &self.metrics)?;
        let mut batch = WriteBatch::default();
        batch.put(record_key(replay.expected.revision), receipt.bytes());
        batch.put(STATE, state_bytes(&replay));
        let out = if h.op == FENCE {
            let writer = self.signer.journal_capability(CapabilityFields {
                namespace: e.namespace,
                account: e.account,
                policy: e.policy,
                lane: e.lane.lane,
                config: e.lane.config,
                grant: replay.grant,
                session: replay.expected.session,
                generation: replay.expected.generation,
                right: WRITER,
            })?;
            batch.put(REGISTRY, writer.bytes());
            FenceResult { receipt, writer }.encode()
        } else {
            Zeroizing::new(receipt.bytes().to_vec())
        };
        let retry = retry_bytes(&req, &out)?;
        batch.put(&rk, &*retry);
        #[cfg(test)]
        if h.op == FENCE {
            if let Some(hook) = &self.hook {
                hook(super::super::Stage::BeforeJournalBatch)?;
            }
        }
        self.db
            .write_opt(batch, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        self.metrics.add(metric::SYNC_BATCH, 1);
        self.audit_inner()?;
        self.barrier()?;
        if self.required(&rk, 4096)? != *retry || self.required(STATE, 147)? != state_bytes(&replay)
        {
            return Err(Error::PersistenceUncertain);
        }
        self.metrics.add(metric::READBACK, 1);
        self.metrics.add(
            match h.op {
                PREPARE => metric::JOURNAL_PREPARED,
                SELECT => metric::JOURNAL_SELECTED,
                _ => metric::JOURNAL_FENCED,
            },
            1,
        );
        self.metrics.add(
            metric::JOURNAL_RECORD_BYTES,
            receipt_size(&out, h.op)? as u64,
        );
        #[cfg(test)]
        if let Some(hook) = &self.hook {
            if h.op == PREPARE {
                hook(super::super::Stage::AfterJournalPrepareSync)?;
            }
            if h.op == FENCE {
                hook(super::super::Stage::AfterJournalFenceSync)?;
            }
        }
        Ok(out.to_vec())
    }
    #[cfg(test)]
    pub fn test_journal_oracle(&self) -> Result<[u64; 8]> {
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.audit_inner()?;
        let (r, records) = self.journal_replay()?;
        let mut bytes = self.jc()?.encode().len();
        let mut it = self.db.raw_iterator();
        it.seek_to_first();
        while it.valid() {
            let k = it.key().ok_or(Error::IntegrityFailure)?;
            let v = it.value().ok_or(Error::IntegrityFailure)?;
            if self.journal_key(k, v) {
                bytes = bytes
                    .checked_add(k.len() + v.len())
                    .ok_or(Error::IntegrityFailure)?;
            }
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        let counts = self.required(admission::ACCOUNTING, 128)?;
        let debit = u64::from_be_bytes(counts[64..72].try_into().unwrap());
        Ok([
            r.expected.revision,
            r.expected.generation,
            r.prepares as u64,
            r.selections as u64,
            r.fences as u64,
            records.len() as u64,
            bytes as u64,
            debit,
        ])
    }
    #[cfg(test)]
    pub fn test_observation(
        &self,
        query: Id,
        prefix: usize,
        expected_override: Option<Expected>,
    ) -> Result<Vec<u8>> {
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        let e = self.enrollment12()?;
        let mut records = self.journal_records()?;
        if prefix > records.len() {
            return Err(Error::Invalid);
        }
        records.truncate(prefix);
        let mut r = Replay::new(&e, &self.metrics);
        for bytes in &records {
            r.accept(
                &SignedReceipt::parse(bytes, &e.pin, &self.metrics)?,
                &e,
                &self.metrics,
            )?;
        }
        Ok(self
            .signer
            .journal_observation(ObservationFields {
                enrollment: e,
                challenge: query,
                expected: expected_override.unwrap_or(r.expected),
                current_grant: r.grant,
                prepares: r.prepares,
                selections: r.selections,
                fences: r.fences,
                records,
            })?
            .bytes()
            .to_vec())
    }
    #[cfg(test)]
    pub fn test_observation_records(
        &self,
        query: Id,
        records: Vec<Vec<u8>>,
        expected: Expected,
        current_grant: Id,
        counts: [u8; 3],
    ) -> Result<Vec<u8>> {
        Ok(self
            .signer
            .journal_observation(ObservationFields {
                enrollment: self.enrollment12()?,
                challenge: query,
                expected,
                current_grant,
                prepares: counts[0],
                selections: counts[1],
                fences: counts[2],
                records,
            })?
            .bytes()
            .to_vec())
    }
    #[cfg(test)]
    pub fn test_journal_capability(&self, fields: CapabilityFields) -> Result<Capability12> {
        self.signer.journal_capability(fields)
    }
    /// Stopped-database corruption only; there is no live production mutation seam.
    #[cfg(test)]
    pub fn test_corrupt_journal(root: &Path, kind: u8) -> Result<()> {
        let db =
            DB::open(&options(false), root.join("db")).map_err(|_| Error::StorageUnavailable)?;
        let mut b = WriteBatch::default();
        match kind {
            1 => b.delete(record_key(1)),
            2 => b.put(STATE, [0; 147]),
            _ => return Err(Error::Invalid),
        }
        db.write_opt(b, &durability())
            .map_err(|_| Error::PersistenceUncertain)
    }
}
fn canonical_request(h: &Header12, body: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(b"PNDRJ12Q\x01".to_vec());
    v.push(h.op);
    v.extend_from_slice(h.capability.bytes());
    v.extend_from_slice(&h.query);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}
fn retry_bytes(request: &[u8], out: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if request.len() > HEADER + MAX_BODY || out.len() > 2 + MAX_RECORD + CAP_LEN12 {
        return Err(Error::Invalid);
    }
    let mut v = Zeroizing::new((request.len() as u16).to_be_bytes().to_vec());
    v.extend_from_slice(request);
    v.extend_from_slice(&(out.len() as u16).to_be_bytes());
    v.extend_from_slice(out);
    Ok(v)
}
fn parse_retry(raw: &[u8]) -> Result<(&[u8], &[u8])> {
    let mut c = Cursor::new(raw);
    let n = u16::from_be_bytes(c.take(2)?.try_into().unwrap()) as usize;
    if n > HEADER + MAX_BODY {
        return Err(Error::IntegrityFailure);
    }
    let request = c.take(n)?;
    let n = u16::from_be_bytes(c.take(2)?.try_into().unwrap()) as usize;
    if n > 2 + MAX_RECORD + CAP_LEN12 {
        return Err(Error::IntegrityFailure);
    }
    let out = c.take(n)?;
    c.end()?;
    Ok((request, out))
}

fn receipt_size(out: &[u8], op: u8) -> Result<usize> {
    if op == FENCE {
        if out.len() < 2 {
            return Err(Error::IntegrityFailure);
        }
        Ok(u16::from_be_bytes(out[..2].try_into().unwrap()) as usize)
    } else {
        Ok(out.len())
    }
}

fn journal_hash(purpose: u8, bytes: &[u8], m: &Metrics) -> Id {
    let mut v = b"CEC-PNDR-S12E-HASH\x01".to_vec();
    v.push(purpose);
    v.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
    v.extend_from_slice(bytes);
    hash(&v, m)
}
