//! S10 operator-sponsored local service units. Authoritative rows share Store's DB
//! and mutex. Parsed ledgers are ephemeral audit results, never an admission sidecar.
use super::publication::wire::Capacity;
use super::*;
use std::{
    io::Write,
    time::{SystemTime, UNIX_EPOCH},
};

// Unit error and literal suboperation only: RocksDB errors may contain paths.
fn admission_failure(stage: &'static str, class: Error) -> Error {
    let _ = writeln!(
        std::io::stderr().lock(),
        "S10_ADMISSION_FAILURE stage={stage} class={class:?}"
    );
    class
}

pub const PERMISSION_BODY: usize = 274;
pub const PERMISSION_LEN: usize = 338;
pub const HEADER: usize = 384;
pub const MEMBER: usize = 140;
pub const TICKET_BODY: usize = 326;
pub const TICKET_LEN: usize = 390;
pub const COMPLETION_BODY: usize = 226;
pub const COMPLETION_LEN: usize = COMPLETION_BODY + 64;
pub const MAX_COMPLETION_SECONDS: u64 = 600;
pub const PROTECTED_BASE: usize = 381;
pub const MAX_PROTECTED: usize = PROTECTED_BASE + 8 * MEMBER + 64;
pub const MAX_BODY: usize = TICKET_LEN + MAX_OBJECT;
pub const MAX_FRAME: usize = HEADER + MAX_BODY;
pub const ACCOUNTING: &[u8] = b"A\x01";
pub const DRAIN: &[u8] = b"Z\x01";
pub const CONFIG_MAX: usize = 512 + 8 * PERMISSION_LEN;

/// Coarse local operator state, without namespace, object, account or key data.
/// Retained obligations are conservative; false is not permission to erase state.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ServiceStatus {
    pub funded: bool,
    pub draining: bool,
    pub retained_obligations: bool,
    pub admission_free_bytes: u64,
}

pub trait Clock: Send + Sync {
    fn seconds(&self) -> Result<u64>;
}
pub struct HostClock;
impl Clock for HostClock {
    fn seconds(&self) -> Result<u64> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|x| x.as_secs())
            .map_err(|_| Error::Invalid)
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct PermissionFields {
    pub namespace: Id,
    pub grant: Id,
    pub account: Id,
    pub policy: Id,
    pub stage: Id,
    pub set_request: Id,
    pub generation: u64,
    pub right: u8,
}
impl PermissionFields {
    pub(crate) fn encode(&self, pin: &Pin) -> Result<Vec<u8>> {
        if !matches!(self.right, 1..=3)
            || self.generation == 0
            || (self.right != 3 && self.set_request != [0; 32])
        {
            return Err(Error::Invalid);
        }
        let mut v = b"PNDRS10C\x01".to_vec();
        for id in [
            pin.network(),
            pin.service(),
            &self.namespace,
            &self.grant,
            &self.account,
            &self.policy,
            &self.stage,
            &self.set_request,
        ] {
            v.extend_from_slice(id);
        }
        v.extend_from_slice(&self.generation.to_be_bytes());
        v.push(self.right);
        Ok(v)
    }
}
#[derive(Clone)]
pub struct Permission {
    raw: Zeroizing<Vec<u8>>,
    fields: PermissionFields,
}
impl Permission {
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn fields(&self) -> &PermissionFields {
        &self.fields
    }
    pub fn verify(raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() != PERMISSION_LEN || &raw[..9] != b"PNDRS10C\x01" {
            return Err(Error::Denied);
        }
        let mut c = Cursor::new(&raw[9..PERMISSION_BODY]);
        if c.id()? != *pin.network() || c.id()? != *pin.service() {
            return Err(Error::Denied);
        }
        let fields = PermissionFields {
            namespace: c.id()?,
            grant: c.id()?,
            account: c.id()?,
            policy: c.id()?,
            stage: c.id()?,
            set_request: c.id()?,
            generation: c.u64()?,
            right: c.u8()?,
        };
        c.end()?;
        if fields.encode(pin)? != raw[..PERMISSION_BODY] {
            return Err(Error::Invalid);
        }
        pin.verify_s10(1, &raw[..PERMISSION_BODY], &raw[PERMISSION_BODY..], m)?;
        Ok(Self {
            raw: Zeroizing::new(raw.to_vec()),
            fields,
        })
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Association {
    pub object: Id,
    pub length: u32,
    pub digest: Id,
    pub grant: Id,
    pub generation: u64,
    pub request: Id,
}
impl Association {
    pub(super) fn from_wire(raw: &[u8]) -> Result<Self> {
        let mut c = Cursor::new(raw);
        let a = Self::read(&mut c)?;
        c.end()?;
        let mut canonical = Vec::new();
        a.encode(&mut canonical);
        if canonical != raw {
            return Err(Error::Invalid);
        }
        Ok(a)
    }
    pub fn from_receipt(r: &Receipt) -> Self {
        let f = r.fields();
        Self {
            object: f.object,
            length: f.length,
            digest: f.digest,
            grant: f.put_grant,
            generation: f.generation,
            request: f.put_request,
        }
    }
    pub fn encode(&self, v: &mut Vec<u8>) {
        v.extend_from_slice(&self.object);
        v.extend_from_slice(&self.length.to_be_bytes());
        v.extend_from_slice(&self.digest);
        v.extend_from_slice(&self.grant);
        v.extend_from_slice(&self.generation.to_be_bytes());
        v.extend_from_slice(&self.request);
    }
    fn read(c: &mut Cursor<'_>) -> Result<Self> {
        let x = Self {
            object: c.id()?,
            length: c.u32()?,
            digest: c.id()?,
            grant: c.id()?,
            generation: c.u64()?,
            request: c.id()?,
        };
        if x.length == 0 || x.length as usize > MAX_OBJECT || x.generation == 0 {
            return Err(Error::Invalid);
        }
        Ok(x)
    }
}
fn canonical(members: &[Association]) -> Result<()> {
    if !(1..=8).contains(&members.len()) {
        return Err(Error::Invalid);
    }
    for a in members {
        if a.length == 0 || a.length as usize > MAX_OBJECT || a.generation == 0 {
            return Err(Error::Invalid);
        }
    }
    if members.windows(2).any(|w| w[0].object >= w[1].object) {
        return Err(Error::Invalid);
    }
    Ok(())
}
pub fn set_units(members: &[Association]) -> Result<u64> {
    canonical(members)?;
    members
        .iter()
        .try_fold(1u64 + members.len() as u64, |a, m| {
            a.checked_add(u64::from(m.length).div_ceil(1024))
                .ok_or(Error::Invalid)
        })
}
pub fn cost(units: u64, start: u64, end: u64) -> Result<u64> {
    if units == 0 || start == 0 || end <= start {
        return Err(Error::Invalid);
    }
    units.checked_mul(end - start).ok_or(Error::Invalid)
}
#[derive(Clone, PartialEq, Eq)]
pub struct TicketFields {
    pub namespace: Id,
    pub account: Id,
    pub policy: Id,
    pub stage: Id,
    pub request: Id,
    pub object: Id,
    pub digest: Id,
    pub generation: u64,
    pub length: u32,
    pub admitted_at: u64,
    pub expires: u64,
}
impl TicketFields {
    pub(crate) fn encode(&self, pin: &Pin) -> Result<Vec<u8>> {
        if self.generation == 0
            || self.length == 0
            || self.length as usize > MAX_OBJECT
            || self.admitted_at == 0
            || self.expires <= self.admitted_at
        {
            return Err(Error::Invalid);
        }
        let mut v = b"PNDRS10T\x01\x01".to_vec();
        for id in [
            pin.network(),
            pin.service(),
            &self.namespace,
            &self.account,
            &self.policy,
            &self.stage,
            &self.request,
            &self.object,
            &self.digest,
        ] {
            v.extend_from_slice(id);
        }
        v.extend_from_slice(&self.generation.to_be_bytes());
        v.extend_from_slice(&self.length.to_be_bytes());
        v.extend_from_slice(&self.admitted_at.to_be_bytes());
        v.extend_from_slice(&self.expires.to_be_bytes());
        Ok(v)
    }
    fn association(&self) -> Association {
        Association {
            object: self.object,
            length: self.length,
            digest: self.digest,
            grant: self.stage,
            generation: self.generation,
            request: self.request,
        }
    }
}
#[derive(Clone)]
pub struct Ticket {
    raw: Vec<u8>,
    fields: TicketFields,
}
impl Ticket {
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn fields(&self) -> &TicketFields {
        &self.fields
    }
    pub(crate) fn parse(raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() != TICKET_LEN || &raw[..10] != b"PNDRS10T\x01\x01" {
            return Err(Error::Invalid);
        }
        let mut c = Cursor::new(&raw[10..TICKET_BODY]);
        if c.id()? != *pin.network() || c.id()? != *pin.service() {
            return Err(Error::Denied);
        }
        let fields = TicketFields {
            namespace: c.id()?,
            account: c.id()?,
            policy: c.id()?,
            stage: c.id()?,
            request: c.id()?,
            object: c.id()?,
            digest: c.id()?,
            generation: c.u64()?,
            length: c.u32()?,
            admitted_at: c.u64()?,
            expires: c.u64()?,
        };
        c.end()?;
        if fields.encode(pin)? != raw[..TICKET_BODY] {
            return Err(Error::Invalid);
        }
        pin.verify_s10(2, &raw[..TICKET_BODY], &raw[TICKET_BODY..], m)?;
        Ok(Self {
            raw: raw.to_vec(),
            fields,
        })
    }
    /// Authenticate a request whose service admission clock can advance after
    /// the caller durably planned it. Every request/term field remains exact.
    pub fn verify_request_timing(
        raw: &[u8],
        pin: &Pin,
        planned: &TicketFields,
        observed_now: u64,
        m: &Metrics,
    ) -> Result<Self> {
        if observed_now >= planned.expires {
            return Err(Error::Denied);
        }
        Self::verify_retained_request_timing(raw, pin, planned, observed_now, m)
    }
    /// Historical authentication of a completed materialization's ticket. This
    /// gives no permission to materialize an expired stage or renew its term.
    pub fn verify_retained_request_timing(
        raw: &[u8],
        pin: &Pin,
        planned: &TicketFields,
        observed_now: u64,
        m: &Metrics,
    ) -> Result<Self> {
        planned.encode(pin)?;
        let checked = Self::parse(raw, pin, m)?;
        let actual = checked.fields();
        if actual.admitted_at < planned.admitted_at || actual.admitted_at > observed_now {
            return Err(Error::Denied);
        }
        let mut expected = planned.clone();
        expected.admitted_at = actual.admitted_at;
        if actual != &expected {
            return Err(Error::Denied);
        }
        Ok(checked)
    }
    pub fn verify(raw: &[u8], pin: &Pin, expected: &TicketFields, m: &Metrics) -> Result<Self> {
        let x = Self::parse(raw, pin, m)?;
        if &x.fields != expected {
            return Err(Error::Denied);
        }
        Ok(x)
    }
}
/// Terminal evidence of one owner-local completion, never a transferable permit.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompletionFields {
    pub stage: Id,
    pub request: Id,
    pub old_ticket_hash: Id,
    pub authorized_at: u64,
    pub not_after: u64,
    pub materialized_at: u64,
    pub receipt_hash: Id,
}
impl CompletionFields {
    pub(crate) fn encode(&self, pin: &Pin) -> Result<Vec<u8>> {
        if self.authorized_at == 0
            || self.not_after <= self.authorized_at
            || self.not_after - self.authorized_at > MAX_COMPLETION_SECONDS
            || self.materialized_at < self.authorized_at
            || self.materialized_at >= self.not_after
        {
            return Err(Error::Invalid);
        }
        let mut raw = b"PNDRS10K\x01\x01".to_vec();
        for id in [
            pin.network(),
            pin.service(),
            &self.stage,
            &self.request,
            &self.old_ticket_hash,
            &self.receipt_hash,
        ] {
            raw.extend_from_slice(id);
        }
        for time in [self.authorized_at, self.not_after, self.materialized_at] {
            raw.extend_from_slice(&time.to_be_bytes());
        }
        Ok(raw)
    }
}
#[derive(Clone)]
pub struct CompletionCertificate {
    raw: Vec<u8>,
    fields: CompletionFields,
}
impl CompletionCertificate {
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn fields(&self) -> &CompletionFields {
        &self.fields
    }
    pub(crate) fn parse(raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() != COMPLETION_LEN || &raw[..10] != b"PNDRS10K\x01\x01" {
            return Err(Error::Invalid);
        }
        let mut c = Cursor::new(&raw[10..COMPLETION_BODY]);
        if c.id()? != *pin.network() || c.id()? != *pin.service() {
            return Err(Error::Denied);
        }
        let stage = c.id()?;
        let request = c.id()?;
        let old_ticket_hash = c.id()?;
        let receipt_hash = c.id()?;
        let fields = CompletionFields {
            stage,
            request,
            old_ticket_hash,
            receipt_hash,
            authorized_at: c.u64()?,
            not_after: c.u64()?,
            materialized_at: c.u64()?,
        };
        c.end()?;
        if fields.encode(pin)? != raw[..COMPLETION_BODY] {
            return Err(Error::Invalid);
        }
        pin.verify_s10(4, &raw[..COMPLETION_BODY], &raw[COMPLETION_BODY..], m)?;
        Ok(Self {
            raw: raw.to_vec(),
            fields,
        })
    }
    /// Authenticate the exact original ticket and ordinary receipt as well as
    /// their completion binding. Current authorization still belongs to Store.
    pub fn verify(
        raw: &[u8],
        pin: &Pin,
        raw_ticket: &[u8],
        receipt: &Receipt,
        m: &Metrics,
    ) -> Result<Self> {
        let ticket = Ticket::parse(raw_ticket, pin, m)?;
        let t = ticket.fields();
        let receipt = Receipt::verify(receipt.bytes(), pin, &t.namespace, &t.object, m)?;
        let cert = Self::parse(raw, pin, m)?;
        let f = cert.fields();
        if f.stage != t.stage
            || f.request != t.request
            || f.old_ticket_hash != hash(ticket.bytes(), m)
            || f.receipt_hash != hash(receipt.bytes(), m)
            || f.authorized_at < t.expires
            || Association::from_receipt(&receipt) != t.association()
        {
            return Err(Error::Denied);
        }
        Ok(cert)
    }
}
#[derive(Clone)]
pub struct CompletedReservation {
    pub receipt: Receipt,
    pub certificate: CompletionCertificate,
}
/// Caller-supplied expectation is not verified state. The resulting Protected is immutable.
#[derive(Clone, PartialEq, Eq)]
pub struct ProtectedFields {
    pub namespace: Id,
    pub account: Id,
    pub policy: Id,
    pub original_grant: Id,
    pub original_request: Id,
    pub operation_grant: Id,
    pub operation_request: Id,
    pub previous: Id,
    pub generation: u64,
    pub admitted_at: u64,
    pub recorded_at: u64,
    pub until: u64,
    pub charge: u64,
    pub units: u64,
    pub step: u8,
    pub members: Vec<Association>,
}
impl ProtectedFields {
    /// Canonical independently saved request expectation; grants no signature.
    pub fn expected_body(&self, pin: &Pin) -> Result<Vec<u8>> {
        self.encode(pin)
    }
    pub(crate) fn encode(&self, pin: &Pin) -> Result<Vec<u8>> {
        canonical(&self.members)?;
        if self.generation == 0
            || self.admitted_at == 0
            || self.recorded_at < self.admitted_at
            || self.until <= self.recorded_at
            || self.charge == 0
            || self.units != set_units(&self.members)?
            || self.step > 2
        {
            return Err(Error::Invalid);
        }
        let mut v = b"PNDRS10P\x01\x02\x01".to_vec(); // class2 LOCAL_DECLARED_SET_PROTECTED; coverage1 DECLARED_OPAQUE_SET_ONLY
        for id in [
            pin.network(),
            pin.service(),
            &self.namespace,
            &self.account,
            &self.policy,
            &self.original_grant,
            &self.original_request,
            &self.operation_grant,
            &self.operation_request,
            &self.previous,
        ] {
            v.extend_from_slice(id);
        }
        for n in [
            self.generation,
            self.admitted_at,
            self.recorded_at,
            self.until,
            self.charge,
            self.units,
        ] {
            v.extend_from_slice(&n.to_be_bytes());
        }
        v.push(self.step);
        v.push(self.members.len() as u8);
        for a in &self.members {
            a.encode(&mut v);
        }
        Ok(v)
    }
}
#[derive(Clone)]
pub struct Protected {
    raw: Vec<u8>,
    fields: ProtectedFields,
}
impl Protected {
    pub fn verify_saved_body(
        raw: &[u8],
        pin: &Pin,
        expected_body: &[u8],
        m: &Metrics,
    ) -> Result<Self> {
        let parsed = Self::parse(raw, pin, m)?;
        if raw.len() != expected_body.len() + 64 || raw[..expected_body.len()] != *expected_body {
            return Err(Error::Denied);
        }
        Ok(parsed)
    }
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn fields(&self) -> &ProtectedFields {
        &self.fields
    }
    pub fn body_identity(&self, m: &Metrics) -> Id {
        hash(&self.raw[..self.raw.len() - 64], m)
    }
    pub fn current_at(&self, now: u64) -> Result<()> {
        if now < self.fields.recorded_at || now >= self.fields.until {
            return Err(Error::Denied);
        }
        Ok(())
    }
    pub(crate) fn parse(raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() < PROTECTED_BASE + MEMBER + 64
            || raw.len() > MAX_PROTECTED
            || &raw[..11] != b"PNDRS10P\x01\x02\x01"
        {
            return Err(Error::Invalid);
        }
        let end = raw.len() - 64;
        let mut c = Cursor::new(&raw[11..end]);
        if c.id()? != *pin.network() || c.id()? != *pin.service() {
            return Err(Error::Denied);
        }
        let mut fields = ProtectedFields {
            namespace: c.id()?,
            account: c.id()?,
            policy: c.id()?,
            original_grant: c.id()?,
            original_request: c.id()?,
            operation_grant: c.id()?,
            operation_request: c.id()?,
            previous: c.id()?,
            generation: c.u64()?,
            admitted_at: c.u64()?,
            recorded_at: c.u64()?,
            until: c.u64()?,
            charge: c.u64()?,
            units: c.u64()?,
            step: c.u8()?,
            members: vec![],
        };
        let n = c.u8()? as usize;
        if !(1..=8).contains(&n) {
            return Err(Error::Invalid);
        }
        for _ in 0..n {
            fields.members.push(Association::read(&mut c)?);
        }
        c.end()?;
        if fields.encode(pin)? != raw[..end] {
            return Err(Error::Invalid);
        }
        pin.verify_s10(3, &raw[..end], &raw[end..], m)?;
        Ok(Self {
            raw: raw.to_vec(),
            fields,
        })
    }
    /// Current initial protection receipt, with service-authenticated actual
    /// timestamps bounded by its original durable request and unchanged term.
    pub fn verify_request_timing(
        raw: &[u8],
        pin: &Pin,
        planned: &ProtectedFields,
        observed_now: u64,
        m: &Metrics,
    ) -> Result<Self> {
        planned.encode(pin)?;
        let checked = Self::parse(raw, pin, m)?;
        let actual = checked.fields();
        if planned.step != 0
            || planned.recorded_at != planned.admitted_at
            || planned.charge != cost(planned.units, planned.admitted_at, planned.until)?
            || actual.admitted_at < planned.admitted_at
            || actual.recorded_at != actual.admitted_at
            || actual.recorded_at > observed_now
            || observed_now >= planned.until
        {
            return Err(Error::Denied);
        }
        let mut expected = planned.clone();
        expected.admitted_at = actual.admitted_at;
        expected.recorded_at = actual.recorded_at;
        expected.charge = cost(expected.units, expected.admitted_at, expected.until)?;
        if actual != &expected {
            return Err(Error::Denied);
        }
        Ok(checked)
    }
    pub fn verify(raw: &[u8], pin: &Pin, expected: &ProtectedFields, m: &Metrics) -> Result<Self> {
        let x = Self::parse(raw, pin, m)?;
        if &x.fields != expected {
            return Err(Error::Denied);
        }
        Ok(x)
    }
}

/// The S21 funding profile changes no payload, staging or migration envelope.
pub const S21_MIGRATION_UNITS: u64 =
    1 + (super::migration::FINITE_METADATA_BYTES as u64).div_ceil(1024) + 256 + 4096;
pub const S21_MIGRATION_RESERVE: u64 = 2 * S21_MIGRATION_UNITS * 999;
pub const S21_PREPAID: u64 = 32_000_000 + S21_MIGRATION_RESERVE;
#[derive(Clone, Copy, PartialEq, Eq)]
enum FundedProfile {
    Legacy,
    S18LabV1,
    S21MigrationV1,
    S28LocalV1,
    DposI5LocalV1,
}
#[derive(Clone)]
pub struct Policy {
    profile: FundedProfile,
    pub capacity: Capacity,
    pub account: Id,
    pub id: Id,
    pub generation: u64,
    pub prepaid: u64,
    pub new_admission_until: u64,
    pub max_funded_until: u64,
    pub drain: u64,
    pub stage_lifetime: u64,
    pub stage_objects: u64,
    pub stage_bytes: u64,
    pub lifetime_reservations: u64,
    pub protected_sets: u64,
    pub protected_members: u64,
    pub protected_bytes: u64,
    pub completion_records: u64,
    pub completion_objects: u64,
    pub completion_bytes: u64,
}
impl Policy {
    pub fn laboratory(account: Id, id: Id) -> Self {
        Self {
            profile: FundedProfile::Legacy,
            capacity: Capacity::Legacy,
            account,
            id,
            generation: 1,
            prepaid: 2000,
            new_admission_until: 200,
            max_funded_until: 1000,
            drain: 20,
            stage_lifetime: 40,
            stage_objects: 8,
            stage_bytes: 8192,
            lifetime_reservations: 16,
            protected_sets: 4,
            protected_members: 16,
            protected_bytes: 16384,
            completion_records: 8,
            completion_objects: 8,
            completion_bytes: 8192,
        }
    }
    /// Explicit finite operator-sponsored S18 profile. Enrollment must separately
    /// bind this capacity to the signed service configuration.
    pub fn s18_laboratory(account: Id, id: Id) -> Self {
        Self {
            profile: FundedProfile::S18LabV1,
            capacity: Capacity::S18LabV1,
            prepaid: 32_000_000,
            stage_bytes: 524288,
            lifetime_reservations: 160,
            protected_sets: 32,
            protected_members: 160,
            protected_bytes: 10 * 1048576,
            completion_records: 64,
            completion_objects: 8,
            completion_bytes: 524288,
            ..Self::laboratory(account, id)
        }
    }
    /// Explicit fresh S21 service funding, including two unchanged finite
    /// migration metadata reservations and the declared return-time admission.
    pub fn s21_laboratory(account: Id, id: Id) -> Self {
        Self {
            profile: FundedProfile::S21MigrationV1,
            prepaid: S21_PREPAID,
            new_admission_until: 980,
            ..Self::s18_laboratory(account, id)
        }
    }
    /// Fresh finite current-local allowance. The absolute epoch is part of
    /// the authenticated policy; old policy identities are never reinterpreted.
    pub fn s28_local(account: Id, id: Id, origin: u64) -> Result<Self> {
        let n = crate::pndr_s28_grant::policy_numbers(origin).map_err(|_| Error::Invalid)?;
        let mut policy = Self::s18_laboratory(account, id);
        policy.profile = FundedProfile::S28LocalV1;
        policy.capacity = Capacity::S28LocalV1;
        policy.generation = n[0];
        policy.prepaid = n[1];
        policy.new_admission_until = n[2];
        policy.max_funded_until = n[3];
        policy.drain = n[4];
        policy.stage_lifetime = n[5];
        policy.stage_objects = n[6];
        policy.stage_bytes = n[7];
        policy.lifetime_reservations = n[8];
        policy.protected_sets = n[9];
        policy.protected_members = n[10];
        policy.protected_bytes = n[11];
        policy.completion_records = n[12];
        policy.completion_objects = n[13];
        policy.completion_bytes = n[14];
        Ok(policy)
    }
    pub fn dpos_i5_local(account: Id, id: Id, origin: u64) -> Result<Self> {
        let mut policy = Self::s28_local(account, id, origin)?;
        policy.profile = FundedProfile::DposI5LocalV1;
        policy.capacity = Capacity::DposI5LocalV1;
        Ok(policy)
    }
    pub fn is_s28_local(&self) -> bool {
        // Common finite tariff family, not authority to substitute identities.
        matches!(self.profile, FundedProfile::S28LocalV1 | FundedProfile::DposI5LocalV1)
    }
    pub fn origin(&self) -> Result<u64> {
        if !self.is_s28_local() {
            return Err(Error::Invalid);
        }
        self.max_funded_until
            .checked_sub(super::publication::wire::S28Local::FUNDED_SECONDS)
            .filter(|n| *n > 0)
            .ok_or(Error::Invalid)
    }
    pub fn monetary_admission_until(&self) -> Result<u64> {
        if self.is_s28_local() {
            self.max_funded_until
                .checked_sub(super::publication::wire::S28Local::MONETARY_ADMISSION_MARGIN)
                .ok_or(Error::Invalid)
        } else {
            Ok(self.new_admission_until)
        }
    }
    pub fn is_s21_laboratory(&self) -> bool {
        self.profile == FundedProfile::S21MigrationV1
    }
    pub fn s21_laboratory_identity() -> Id {
        let mut bytes = b"CEC-PNDR-S21-FUNDED-MIGRATION-v1\0".to_vec();
        bytes.extend(Capacity::S18LabV1.identity());
        bytes.extend((super::migration::FINITE_METADATA_BYTES as u64).to_be_bytes());
        bytes.extend(S21_MIGRATION_UNITS.to_be_bytes());
        bytes.extend(2u64.to_be_bytes());
        for value in Self::s21_laboratory([0; 32], [0; 32]).numbers() {
            bytes.extend(value.to_be_bytes());
        }
        super::publication::wire::digest(&bytes)
    }
    fn numbers(&self) -> [u64; 16] {
        [
            self.generation,
            self.prepaid,
            self.new_admission_until,
            self.max_funded_until,
            self.drain,
            self.stage_lifetime,
            self.stage_objects,
            self.stage_bytes,
            self.lifetime_reservations,
            self.protected_sets,
            self.protected_members,
            self.protected_bytes,
            self.completion_records,
            self.completion_objects,
            self.completion_bytes,
            1,
        ]
    }
    fn validate(&self, limits: Limits) -> Result<()> {
        let n = self.numbers();
        let s18 = self.capacity == Capacity::S18LabV1;
        let reservations_cap = if self.capacity.is_extended_local() {
            super::publication::wire::S28Local::MAX_MEMBERS as u64
        } else if s18 {
            160
        } else {
            128
        };
        if n.iter().any(|x| *x == 0)
            || self.lifetime_reservations > reservations_cap
            || match self.profile {
                FundedProfile::Legacy => self.capacity != Capacity::Legacy,
                FundedProfile::S18LabV1 => {
                    !s18 || n != Self::s18_laboratory(self.account, self.id).numbers()
                }
                FundedProfile::S21MigrationV1 => {
                    !s18 || n != Self::s21_laboratory(self.account, self.id).numbers()
                }
                FundedProfile::S28LocalV1 => {
                    self.capacity != Capacity::S28LocalV1
                        || n != Self::s28_local(self.account, self.id, self.origin()?)?.numbers()
                }
                FundedProfile::DposI5LocalV1 => {
                    self.capacity != Capacity::DposI5LocalV1
                        || n != Self::dpos_i5_local(self.account, self.id, self.origin()?)?.numbers()
                }
            }
            || self.protected_sets > self.capacity.max_sets() as u64
            || self.protected_members
                > if self.capacity.is_extended_local() {
                    self.capacity.max_members() as u64
                } else {
                    256
                }
            || self.protected_members > self.protected_sets * 8
            || self.completion_records != self.protected_sets * 2
            || self.stage_objects > self.lifetime_reservations
            || self
                .new_admission_until
                .checked_add(self.drain)
                .is_none_or(|x| x > self.max_funded_until)
            || self
                .stage_objects
                .checked_add(self.protected_members)
                .and_then(|x| x.checked_add(self.completion_objects))
                .is_none_or(|x| x > limits.objects as u64)
            || self
                .stage_bytes
                .checked_add(self.protected_bytes)
                .and_then(|x| x.checked_add(self.completion_bytes))
                .is_none_or(|x| x > limits.bytes)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn encode(&self, v: &mut Vec<u8>) {
        match self.profile {
            FundedProfile::Legacy => v.extend_from_slice(b"PNDRS10F\x01"),
            FundedProfile::S18LabV1 => {
                v.extend_from_slice(b"PNDRS10F\x02");
                v.extend_from_slice(&Capacity::S18LabV1.identity());
            }
            FundedProfile::S21MigrationV1 => {
                v.extend_from_slice(b"PNDRS10F\x03");
                v.extend_from_slice(&Self::s21_laboratory_identity());
            }
            FundedProfile::S28LocalV1 => {
                v.extend_from_slice(b"PNDRS10F\x04");
                v.extend_from_slice(&Capacity::S28LocalV1.identity());
            }
            FundedProfile::DposI5LocalV1 => {
                v.extend_from_slice(b"PNDRS10F\x05");
                v.extend_from_slice(&Capacity::DposI5LocalV1.identity());
            }
        }
        v.extend_from_slice(&self.account);
        v.extend_from_slice(&self.id);
        for n in self.numbers() {
            v.extend_from_slice(&n.to_be_bytes());
        }
    }
    fn read(c: &mut Cursor<'_>) -> Result<Self> {
        let (capacity, profile) = match c.take(9)? {
            b"PNDRS10F\x01" => (Capacity::Legacy, FundedProfile::Legacy),
            b"PNDRS10F\x02" => {
                if c.id()? != Capacity::S18LabV1.identity() {
                    return Err(Error::Invalid);
                }
                (Capacity::S18LabV1, FundedProfile::S18LabV1)
            }
            b"PNDRS10F\x03" => {
                if c.id()? != Self::s21_laboratory_identity() {
                    return Err(Error::Invalid);
                }
                (Capacity::S18LabV1, FundedProfile::S21MigrationV1)
            }
            b"PNDRS10F\x04" => {
                if c.id()? != Capacity::S28LocalV1.identity() {
                    return Err(Error::Invalid);
                }
                (Capacity::S28LocalV1, FundedProfile::S28LocalV1)
            }
            b"PNDRS10F\x05" => {
                if c.id()? != Capacity::DposI5LocalV1.identity() {
                    return Err(Error::Invalid);
                }
                (Capacity::DposI5LocalV1, FundedProfile::DposI5LocalV1)
            }
            _ => return Err(Error::Invalid),
        };
        let account = c.id()?;
        let id = c.id()?;
        let mut n = [0; 16];
        for x in &mut n {
            *x = c.u64()?;
        }
        if n[15] != 1 {
            return Err(Error::Invalid);
        }
        Ok(Self {
            profile,
            capacity,
            account,
            id,
            generation: n[0],
            prepaid: n[1],
            new_admission_until: n[2],
            max_funded_until: n[3],
            drain: n[4],
            stage_lifetime: n[5],
            stage_objects: n[6],
            stage_bytes: n[7],
            lifetime_reservations: n[8],
            protected_sets: n[9],
            protected_members: n[10],
            protected_bytes: n[11],
            completion_records: n[12],
            completion_objects: n[13],
            completion_bytes: n[14],
        })
    }
}
pub struct FundedProvisioned {
    pub legacy: Provisioned,
    pub permissions: Vec<Permission>,
    pub policy: Policy,
}
pub(crate) struct FundedConfig {
    pub policy: Policy,
    pub permissions: Vec<Permission>,
}
impl FundedConfig {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut v = vec![];
        self.policy.encode(&mut v);
        v.push(self.permissions.len() as u8);
        for p in &self.permissions {
            v.extend_from_slice(p.bytes());
        }
        v
    }
    pub(crate) fn parse(
        raw: &[u8],
        signer: &ServiceSigner,
        legacy: &[Capability],
        limits: Limits,
        m: &Metrics,
    ) -> Result<Self> {
        Self::parse_with_pin(raw, &signer.pin, legacy, limits, m)
    }
    /// Read-only authentication needs the retained public pin, never its signer.
    pub(crate) fn parse_with_pin(
        raw: &[u8],
        pin: &Pin,
        legacy: &[Capability],
        limits: Limits,
        m: &Metrics,
    ) -> Result<Self> {
        let mut c = Cursor::new(raw);
        let policy = Policy::read(&mut c)?;
        policy.validate(limits)?;
        if legacy
            .iter()
            .any(|cap| cap.grant().capacity != policy.capacity)
        {
            return Err(Error::Invalid);
        }
        let n = c.u8()? as usize;
        if !(3..=8).contains(&n) {
            return Err(Error::Invalid);
        }
        let mut permissions = vec![];
        let mut ids = BTreeSet::new();
        let mut rights = BTreeSet::new();
        for _ in 0..n {
            let p = Permission::verify(c.take(PERMISSION_LEN)?, pin, m)?;
            let f = p.fields();
            if !ids.insert(f.grant)
                || f.account != policy.account
                || f.policy != policy.id
                || f.generation != policy.generation
                || !legacy.iter().any(|l| {
                    l.grant().right == 1
                        && l.grant().id == f.stage
                        && l.grant().generation == f.generation
                        && l.grant().namespace == f.namespace
                })
                || (f.right == 1 && f.stage != f.grant)
            {
                return Err(Error::Invalid);
            }
            rights.insert(f.right);
            permissions.push(p);
        }
        c.end()?;
        if rights != BTreeSet::from([1, 2, 3]) {
            return Err(Error::Invalid);
        }
        Ok(Self {
            policy,
            permissions,
        })
    }
}
struct Cursor<'a> {
    raw: &'a [u8],
    pos: usize,
}
impl<'a> Cursor<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, pos: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let e = self.pos.checked_add(n).ok_or(Error::Invalid)?;
        let v = self.raw.get(self.pos..e).ok_or(Error::Invalid)?;
        self.pos = e;
        Ok(v)
    }
    fn id(&mut self) -> Result<Id> {
        Ok(self.take(32)?.try_into().unwrap())
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.take(8)?.try_into().unwrap()))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().unwrap()))
    }
    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn end(&self) -> Result<()> {
        if self.pos == self.raw.len() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}

pub struct Header10 {
    pub op: u8,
    pub permission: Permission,
    pub request: Id,
    pub length: usize,
}
impl Header10 {
    pub fn parse(declared: usize, raw: &[u8], pin: &Pin, m: &Metrics) -> Result<Self> {
        if raw.len() != HEADER || &raw[..9] != b"PNDRS10Q\x01" || !matches!(raw[9], 1..=6) {
            return Err(Error::Invalid);
        }
        let length = u32::from_be_bytes(raw[380..384].try_into().unwrap()) as usize;
        let bounded = match raw[9] {
            1 => length == 76,
            2 => (TICKET_LEN + 1..=MAX_BODY).contains(&length),
            3 => (9 + MEMBER..=9 + 8 * MEMBER).contains(&length),
            4 => length == 104,
            5 => length == 64,
            6 => length == TICKET_LEN,
            _ => false,
        };
        if !bounded || HEADER.checked_add(length) != Some(declared) {
            return Err(Error::Invalid);
        }
        let permission = Permission::verify(&raw[10..348], pin, m)?;
        let right = permission.fields.right;
        if !matches!(
            (raw[9], right),
            (1 | 2 | 6, 1) | (3, 2) | (4, 3) | (5, 2 | 3)
        ) {
            return Err(Error::Denied);
        }
        Ok(Self {
            op: raw[9],
            permission,
            request: raw[348..380].try_into().unwrap(),
            length,
        })
    }
}
pub fn request(op: u8, cap: &Permission, query: Id, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if body.len() > MAX_BODY {
        return Err(Error::Invalid);
    }
    let mut v = Zeroizing::new(Vec::new());
    v.extend_from_slice(&((HEADER + body.len()) as u32).to_be_bytes());
    v.extend_from_slice(b"PNDRS10Q\x01");
    v.push(op);
    v.extend_from_slice(cap.bytes());
    v.extend_from_slice(&query);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    Ok(v)
}
pub fn reserve_body(object: Id, length: u32, digest: Id, expiry: u64) -> Vec<u8> {
    let mut v = object.to_vec();
    v.extend_from_slice(&length.to_be_bytes());
    v.extend_from_slice(&digest);
    v.extend_from_slice(&expiry.to_be_bytes());
    v
}
pub fn protect_body(until: u64, members: &[Association]) -> Result<Vec<u8>> {
    canonical(members)?;
    let mut v = until.to_be_bytes().to_vec();
    v.push(members.len() as u8);
    for a in members {
        a.encode(&mut v);
    }
    Ok(v)
}
pub fn renew_body(original_grant: Id, original_request: Id, previous: Id, until: u64) -> Vec<u8> {
    let mut v = original_grant.to_vec();
    v.extend_from_slice(&original_request);
    v.extend_from_slice(&previous);
    v.extend_from_slice(&until.to_be_bytes());
    v
}
pub(crate) fn response(op: u8, query: &Id, r: Result<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    let mut v = Zeroizing::new(vec![0; 4]);
    v.extend_from_slice(b"PNDRS10R\x01");
    v.push(op);
    v.push(r.as_ref().err().map_or(0, |x| *x as u8));
    v.extend_from_slice(query);
    if let Ok(b) = r {
        v.extend_from_slice(&b);
    }
    let n = (v.len() - 4) as u32;
    v[..4].copy_from_slice(&n.to_be_bytes());
    v
}
pub fn response_body<'a>(raw: &'a [u8], op: u8, query: &Id) -> Result<&'a [u8]> {
    if raw.len() < 47
        || raw.len() > 47 + MAX_BODY
        || u32::from_be_bytes(raw[..4].try_into().unwrap()) as usize != raw.len() - 4
        || &raw[4..13] != b"PNDRS10R\x01"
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

#[derive(Clone)]
struct Reservation {
    ticket: Ticket,
    materialized: u64,
    expired: u64,
}
impl Reservation {
    fn encode(&self) -> Vec<u8> {
        let mut v = self.ticket.raw.clone();
        v.extend_from_slice(&self.materialized.to_be_bytes());
        v.extend_from_slice(&self.expired.to_be_bytes());
        v
    }
}
#[derive(Clone, Default)]
struct Ledger {
    stages: BTreeMap<Vec<u8>, Reservation>,
    completions: BTreeMap<Vec<u8>, CompletionCertificate>,
    sets: BTreeMap<Vec<u8>, Protected>,
    renewals: BTreeMap<Vec<u8>, Protected>,
    disabled: BTreeMap<Id, u64>,
    drain: u64,
    publication: super::publication::Funding,
    migration_spent: u64,
}
/// One fully validated S10 view for a single immutable historical publication
/// audit. It grants no live currentness, writer or mutation authority. Callers
/// discard it when that audit returns, before any durable batch may run.
pub(super) struct HistoricalProtectionAudit {
    ledger: Ledger,
}
impl HistoricalProtectionAudit {
    pub(super) fn catalog_sources<'a>(
        &'a self,
        associations: &'a super::AuditedAssociations,
    ) -> Result<Vec<super::catalog::CatalogSource<'a>>> {
        use super::catalog::CatalogSource;
        let mut records = Vec::new();
        for row in self
            .ledger
            .stages
            .values()
            .filter(|row| row.materialized != 0)
        {
            let (receipt, _) = associations
                .get(&row.ticket.fields.object)
                .ok_or(Error::IntegrityFailure)?;
            records.push(CatalogSource::Object(receipt));
        }
        for row in self.ledger.sets.values() {
            records.push(CatalogSource::Protection(row));
        }
        for row in self.ledger.renewals.values() {
            records.push(CatalogSource::Renewal(row));
        }
        Ok(records)
    }
    pub(super) fn visit(
        &self,
        references: &[[u8; 64]],
        mut check: impl FnMut(&Protected) -> Result<()>,
    ) -> Result<()> {
        for raw in references {
            let grant: Id = raw[..32].try_into().map_err(|_| Error::Invalid)?;
            let request: Id = raw[32..].try_into().map_err(|_| Error::Invalid)?;
            let original = self
                .ledger
                .sets
                .get(&key(b'P', &[&grant, &request]))
                .ok_or(Error::Denied)?;
            check(self.ledger.latest(original))?;
        }
        Ok(())
    }
}

impl Ledger {
    /// S10 never reclaims materialized protected O/I/R rows or memberships on
    /// expiry. A v2 completion hold references these same allocated objects;
    /// it does not reserve a second physical copy from the metadata allowance.
    fn protected_occupancy(&self) -> Result<(u64, u64)> {
        let mut objects = BTreeMap::new();
        for protection in self.sets.values() {
            for association in &protection.fields.members {
                if objects
                    .insert(association.object, association.length)
                    .is_some_and(|length| length != association.length)
                {
                    return Err(Error::IntegrityFailure);
                }
            }
        }
        let bytes = objects.values().try_fold(0u64, |total, length| {
            total
                .checked_add(u64::from(*length))
                .ok_or(Error::IntegrityFailure)
        })?;
        Ok((objects.len() as u64, bytes))
    }
    fn refs(&self) -> BTreeSet<Vec<u8>> {
        let mut refs = BTreeSet::new();
        for r in self.sets.values() {
            for a in &r.fields.members {
                refs.insert(key(
                    b'M',
                    &[
                        &a.object,
                        &r.fields.original_grant,
                        &r.fields.original_request,
                    ],
                ));
            }
        }
        refs
    }
    fn retained(&self, object: &Id) -> bool {
        self.sets
            .values()
            .any(|r| r.fields.members.iter().any(|a| &a.object == object))
    }
    fn latest<'a>(&'a self, origin: &Protected) -> &'a Protected {
        let f = &origin.fields;
        self.renewals
            .values()
            .filter(|r| {
                r.fields.original_grant == f.original_grant
                    && r.fields.original_request == f.original_request
            })
            .max_by_key(|r| r.fields.step)
            .unwrap_or_else(|| {
                self.sets
                    .get(&key(b'P', &[&f.original_grant, &f.original_request]))
                    .unwrap()
            })
    }
    fn counts(&self) -> Result<[u64; 16]> {
        let mut n = [0u64; 16];
        n[8] = self
            .publication
            .spent
            .checked_add(self.migration_spent)
            .ok_or(Error::IntegrityFailure)?;
        n[0] = self.stages.len() as u64;
        n[5] = self.sets.len() as u64;
        n[9] = self.renewals.len() as u64;
        n[14] = u64::from(self.drain != 0);
        n[13] = self.drain;
        for r in self.stages.values() {
            let f = &r.ticket.fields;
            n[13] = n[13].max(f.admitted_at).max(r.materialized).max(r.expired);
            if r.materialized != 0 {
                n[10] += 1;
                n[11] += u64::from(f.length);
                if !self.retained(&f.object) {
                    n[3] += 1;
                    n[4] += u64::from(f.length);
                }
            } else if r.expired == 0 {
                n[1] += 1;
                n[2] += u64::from(f.length);
            } else {
                n[12] += 1;
            }
        }
        for r in self.sets.values() {
            n[6] += r.fields.members.len() as u64;
            for a in &r.fields.members {
                n[7] += u64::from(a.length);
            }
        }
        for r in self.sets.values().chain(self.renewals.values()) {
            n[8] = n[8]
                .checked_add(r.fields.charge)
                .ok_or(Error::IntegrityFailure)?;
            n[13] = n[13].max(r.fields.recorded_at);
        }
        for t in self.disabled.values() {
            n[13] = n[13].max(*t);
        }
        n[15] = 1
            + n[0]
            + n[5]
            + n[9]
            + self.refs().len() as u64
            + self.disabled.len() as u64
            + n[14]
            + self.completions.len() as u64;
        Ok(n)
    }
}
fn encode_counts(n: [u64; 16]) -> Vec<u8> {
    n.into_iter().flat_map(u64::to_be_bytes).collect()
}

impl Store {
    pub fn provision_funded(
        root: &Path,
        network: Id,
        namespace: Id,
        limits: Limits,
        grants: Vec<Grant>,
        policy: Policy,
        permissions: Vec<PermissionFields>,
        metrics: Arc<Metrics>,
    ) -> Result<FundedProvisioned> {
        policy.validate(limits)?;
        if grants.iter().any(|grant| grant.capacity != policy.capacity) {
            return Err(Error::Invalid);
        }
        Self::provision_inner(
            root,
            network,
            namespace,
            limits,
            grants,
            Some((policy, permissions)),
            metrics,
        )
        .map(|(legacy, funded)| {
            let f = funded.unwrap();
            FundedProvisioned {
                legacy,
                permissions: f.permissions,
                policy: f.policy,
            }
        })
    }
    pub fn funded(&self) -> bool {
        self.config.funded.is_some()
    }
    pub(super) fn fc(&self) -> Result<&FundedConfig> {
        self.config.funded.as_ref().ok_or(Error::Denied)
    }
    pub fn authorize10(&self, cap: &Permission) -> Result<()> {
        let f = self.fc()?;
        if !f.permissions.iter().any(|p| p.bytes() == cap.bytes()) {
            return Err(Error::Denied);
        }
        Permission::verify(cap.bytes(), &self.signer.pin, &self.metrics)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        Ok(())
    }
    fn enabled(&self, l: &Ledger, p: &Permission) -> Result<()> {
        if l.disabled.contains_key(&p.fields.grant) {
            Err(Error::Denied)
        } else {
            Ok(())
        }
    }
    fn now(&self, l: &Ledger) -> Result<u64> {
        self.now_with_floor(l, &mut None)
    }
    // The floor belongs to one immutable ledger visit. Only accounting is
    // reused: each reference still reads the clock before checking its term.
    fn now_with_floor(&self, l: &Ledger, floor: &mut Option<u64>) -> Result<u64> {
        let now = self.clock.seconds()?;
        if now == 0 {
            return Err(Error::Invalid);
        }
        let minimum = match *floor {
            Some(value) => value,
            None => {
                let value = l.counts()?[13];
                *floor = Some(value);
                value
            }
        };
        if now < minimum {
            return Err(Error::Invalid);
        }
        Ok(now)
    }
    fn budget(&self, l: &Ledger) -> Result<()> {
        self.budget_with_migration_credit(l, (0, 0))
    }
    fn budget_with_migration_credit(&self, l: &Ledger, credit: (u64, u64)) -> Result<()> {
        let p = &self.fc()?.policy;
        let n = l.counts()?;
        let retained = l.protected_occupancy()?;
        let holds = self.migration_remaining_hold()?;
        let holds = (
            holds
                .0
                .checked_sub(credit.0)
                .ok_or(Error::IntegrityFailure)?,
            holds
                .1
                .checked_sub(credit.1)
                .ok_or(Error::IntegrityFailure)?,
        );
        if n[0] > p.lifetime_reservations
            || n[1] + n[3] > p.stage_objects
            || n[2] + n[4] > p.stage_bytes
            || n[5] > p.protected_sets
            || n[6] > p.protected_members
            || n[7] > p.protected_bytes
            || n[8] > p.prepaid
            || n[9]
                .checked_add(l.publication.transactions)
                .and_then(|n| n.checked_add(l.completions.len() as u64))
                .is_none_or(|n| n > p.completion_records)
            || l.publication.members > retained.0
            || l.publication.bytes > retained.1
            || n[1] + n[10] > u64::from(self.config.limits.objects) - p.completion_objects
            || n[2] + n[11] > self.config.limits.bytes - p.completion_bytes
            || n[1]
                .checked_add(n[10])
                .and_then(|n| n.checked_add(holds.0))
                .is_none_or(|n| n > self.config.limits.objects as u64)
            || n[2]
                .checked_add(n[11])
                .and_then(|n| n.checked_add(holds.1))
                .is_none_or(|n| n > self.config.limits.bytes)
        {
            return Err(Error::Busy);
        }
        if !l.completions.is_empty() {
            // Share the unchanged authenticated catalog metadata allowance.
            // Predict the post-batch event bytes from the ledger, including
            // this completion's ordinary event; no new reserve is provisioned.
            let catalog = self.config.catalog.as_ref().ok_or(Error::Denied)?;
            let mut metadata = 42u64 + 2 * super::catalog::MAX_CONFIG as u64;
            metadata = metadata
                .checked_add(
                    (l.completions.len() as u64)
                        .checked_mul((66 + COMPLETION_LEN) as u64)
                        .ok_or(Error::Busy)?,
                )
                .ok_or(Error::Busy)?;
            metadata = metadata
                .checked_add(n[10].checked_mul((64 + 318) as u64).ok_or(Error::Busy)?)
                .ok_or(Error::Busy)?;
            for record in l.sets.values().chain(l.renewals.values()) {
                metadata = metadata
                    .checked_add((64 + record.bytes().len()) as u64)
                    .ok_or(Error::Busy)?;
            }
            if metadata > catalog.reserved {
                return Err(Error::Busy);
            }
        }
        for g in self.config.grants.iter().filter(|g| g.grant().right == 1) {
            let mut objects = 0;
            let mut bytes = 0;
            for r in l
                .stages
                .values()
                .filter(|r| r.ticket.fields.stage == g.grant().id)
            {
                if r.materialized != 0 || r.expired == 0 {
                    objects += 1;
                    bytes += u64::from(r.ticket.fields.length);
                }
            }
            if objects > u64::from(g.grant().max_objects) || bytes > g.grant().max_bytes {
                return Err(Error::Busy);
            }
        }
        Ok(())
    }
    pub(super) fn admission_key(&self, k: &[u8], v: &[u8]) -> bool {
        if !self.funded() {
            return false;
        }
        match k.first() {
            Some(b'A') => k == ACCOUNTING && v.len() == 128,
            Some(b'Z') => k == DRAIN && v.len() == 8,
            Some(b'V') => k.len() == 66 && v.len() == TICKET_LEN + 16,
            Some(b'K') => k.len() == 66 && v.len() == COMPLETION_LEN,
            Some(b'P' | b'E') => k.len() == 66 && v.len() <= MAX_PROTECTED,
            Some(b'M') => k.len() == 98 && v == [1],
            Some(b'D') => k.len() == 34 && v.len() == 8,
            _ => false,
        }
    }
    fn ledger(&self) -> Result<Ledger> {
        self.ledger_with_receipts(|object| self.association(object).map(|(receipt, _)| receipt))
    }
    fn ledger_with_receipts(
        &self,
        mut receipt: impl FnMut(&Id) -> Result<Receipt>,
    ) -> Result<Ledger> {
        let f = self.fc()?;
        let mut l = Ledger::default();
        l.publication = self.publication_funding()?;
        l.migration_spent = self.migration_spent()?;
        let mut refs = BTreeSet::new();
        let mut it = self.db.raw_iterator();
        it.seek_to_first();
        let mut seen = 0;
        while it.valid() {
            seen += 1;
            if seen > self.catalog_row_limit()? {
                return Err(Error::IntegrityFailure);
            }
            let k = it.key().ok_or(Error::IntegrityFailure)?;
            let v = it.value().ok_or(Error::IntegrityFailure)?;
            match k[0] {
                b'V' => {
                    let ticket = Ticket::parse(&v[..TICKET_LEN], &self.audit_pin, &self.metrics)?;
                    let mut c = Cursor::new(&v[TICKET_LEN..]);
                    let r = Reservation {
                        ticket,
                        materialized: c.u64()?,
                        expired: c.u64()?,
                    };
                    c.end()?;
                    let t = &r.ticket.fields;
                    if k != key(b'V', &[&t.stage, &t.request])
                        || t.namespace != self.config.namespace
                        || t.account != f.policy.account
                        || t.policy != f.policy.id
                        || t.generation != f.policy.generation
                        || t.admitted_at >= f.policy.new_admission_until
                        || t.expires - t.admitted_at > f.policy.stage_lifetime
                        || !f
                            .permissions
                            .iter()
                            .any(|p| p.fields.right == 1 && p.fields.grant == t.stage)
                        || (r.materialized != 0 && r.materialized < t.admitted_at)
                        || (r.expired != 0 && r.expired < t.expires)
                    {
                        return Err(Error::IntegrityFailure);
                    }
                    if r.materialized != 0 {
                        let receipt = receipt(&t.object)?;
                        if Association::from_receipt(&receipt) != t.association() {
                            return Err(Error::IntegrityFailure);
                        }
                    } else if self
                        .read(&key(b'O', &[&t.namespace, &t.object]), MAX_OBJECT)?
                        .is_some()
                        || self
                            .read(&key(b'I', &[&t.namespace, &t.object]), 318)?
                            .is_some()
                        || self
                            .read(&key(b'R', &[&t.namespace, &t.stage, &t.request]), 318)?
                            .is_some()
                    {
                        return Err(Error::IntegrityFailure);
                    }
                    l.stages.insert(k.to_vec(), r);
                }
                b'K' => {
                    let cert = CompletionCertificate::parse(v, &self.audit_pin, &self.metrics)?;
                    let cf = cert.fields();
                    if k != key(b'K', &[&cf.stage, &cf.request]) {
                        return Err(Error::IntegrityFailure);
                    }
                    l.completions.insert(k.to_vec(), cert);
                }
                b'P' | b'E' => {
                    let r = Protected::parse(v, &self.audit_pin, &self.metrics)?;
                    let p = &r.fields;
                    let right = if k[0] == b'P' { 2 } else { 3 };
                    let cap = f
                        .permissions
                        .iter()
                        .find(|c| c.fields.grant == p.operation_grant && c.fields.right == right)
                        .ok_or(Error::IntegrityFailure)?;
                    if k != key(k[0], &[&p.operation_grant, &p.operation_request])
                        || p.namespace != self.config.namespace
                        || p.account != f.policy.account
                        || p.policy != f.policy.id
                        || p.generation != f.policy.generation
                        || p.until > f.policy.max_funded_until
                        || p.members
                            .iter()
                            .any(|a| a.grant != cap.fields.stage || a.generation != p.generation)
                    {
                        return Err(Error::IntegrityFailure);
                    }
                    if k[0] == b'P' {
                        if p.step != 0
                            || p.previous != [0; 32]
                            || p.original_grant != p.operation_grant
                            || p.original_request != p.operation_request
                            || p.admitted_at != p.recorded_at
                            || p.admitted_at >= f.policy.new_admission_until
                            || p.until - p.admitted_at < f.policy.drain
                            || cost(p.units, p.admitted_at, p.until)? != p.charge
                        {
                            return Err(Error::IntegrityFailure);
                        }
                        l.sets.insert(k.to_vec(), r);
                    } else {
                        if p.step == 0 || cap.fields.set_request != p.original_request {
                            return Err(Error::IntegrityFailure);
                        }
                        l.renewals.insert(k.to_vec(), r);
                    }
                }
                b'M' => {
                    refs.insert(k.to_vec());
                }
                b'D' => {
                    let id: Id = k[2..].try_into().map_err(|_| Error::IntegrityFailure)?;
                    if !f.permissions.iter().any(|p| p.fields.grant == id) {
                        return Err(Error::IntegrityFailure);
                    }
                    let t = u64::from_be_bytes(v.try_into().map_err(|_| Error::IntegrityFailure)?);
                    if t == 0 {
                        return Err(Error::IntegrityFailure);
                    }
                    l.disabled.insert(id, t);
                }
                b'Z' => {
                    l.drain =
                        u64::from_be_bytes(v.try_into().map_err(|_| Error::IntegrityFailure)?);
                    if l.drain == 0 {
                        return Err(Error::IntegrityFailure);
                    }
                }
                _ => (),
            }
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        // A late V transition requires exactly one matching terminal certificate;
        // an orphan, an early-materialization certificate or released hold fails.
        for (k, r) in &l.stages {
            let t = r.ticket.fields();
            let ck = key(b'K', &[&t.stage, &t.request]);
            if r.materialized >= t.expires && r.materialized != 0 {
                let cert = l.completions.get(&ck).ok_or(Error::IntegrityFailure)?;
                let object_receipt = receipt(&t.object)?;
                CompletionCertificate::verify(
                    cert.bytes(),
                    &self.audit_pin,
                    r.ticket.bytes(),
                    &object_receipt,
                    &self.metrics,
                )
                .map_err(|_| Error::IntegrityFailure)?;
                let cf = cert.fields();
                if cf.materialized_at != r.materialized
                    || cf.not_after > f.policy.max_funded_until
                    || (r.expired != 0 && r.expired < r.materialized)
                    || l.disabled
                        .get(&t.stage)
                        .is_some_and(|at| r.materialized > *at)
                {
                    return Err(Error::IntegrityFailure);
                }
            } else if l.completions.contains_key(&ck) {
                return Err(Error::IntegrityFailure);
            }
            if k != &key(b'V', &[&t.stage, &t.request]) {
                return Err(Error::IntegrityFailure);
            }
        }
        if l.completions.values().any(|cert| {
            let f = cert.fields();
            !l.stages.contains_key(&key(b'V', &[&f.stage, &f.request]))
        }) {
            return Err(Error::IntegrityFailure);
        }
        // Every protected membership must retain exact original O/I/R and its staging origin.
        for r in l.sets.values() {
            for a in &r.fields.members {
                let origin = l
                    .stages
                    .get(&key(b'V', &[&a.grant, &a.request]))
                    .ok_or(Error::IntegrityFailure)?;
                if origin.materialized == 0
                    || origin.materialized < origin.ticket.fields.admitted_at
                    || origin.materialized > r.fields.admitted_at
                    || origin.ticket.fields.association() != *a
                {
                    return Err(Error::IntegrityFailure);
                }
                // The origin audit establishes timely materialization or its exact
                // signed owner completion before fresh protection sponsorship.
                // The protected signature keeps its actual admission time.
                let receipt = receipt(&a.object)?;
                if Association::from_receipt(&receipt) != *a {
                    return Err(Error::IntegrityFailure);
                }
            }
        }
        for r in l.renewals.values() {
            let p = &r.fields;
            let origin = l
                .sets
                .get(&key(b'P', &[&p.original_grant, &p.original_request]))
                .ok_or(Error::IntegrityFailure)?;
            let prior = if p.step == 1 {
                origin
            } else {
                l.renewals
                    .values()
                    .find(|x| {
                        x.fields.original_grant == p.original_grant
                            && x.fields.original_request == p.original_request
                            && x.fields.step + 1 == p.step
                    })
                    .ok_or(Error::IntegrityFailure)?
            };
            if l.renewals
                .values()
                .filter(|x| {
                    x.fields.original_grant == p.original_grant
                        && x.fields.original_request == p.original_request
                        && x.fields.step == p.step
                })
                .count()
                != 1
                || p.members != origin.fields.members
                || p.admitted_at != origin.fields.admitted_at
                || p.units != origin.fields.units
                || p.previous != prior.body_identity(&self.metrics)
                || p.recorded_at < prior.fields.recorded_at
                || p.recorded_at >= prior.fields.until
                || cost(p.units, prior.fields.until, p.until)? != p.charge
            {
                return Err(Error::IntegrityFailure);
            }
        }
        for r in l.sets.values().chain(l.renewals.values()) {
            if l.disabled
                .get(&r.fields.operation_grant)
                .is_some_and(|t| r.fields.recorded_at > *t)
            {
                return Err(Error::IntegrityFailure);
            }
            if r.fields.step == 0 && l.drain != 0 && r.fields.recorded_at > l.drain {
                return Err(Error::IntegrityFailure);
            }
        }
        if refs != l.refs() || self.required(ACCOUNTING, 128)? != encode_counts(l.counts()?) {
            return Err(Error::IntegrityFailure);
        }
        self.budget(&l).map_err(|_| Error::IntegrityFailure)?;
        let n = l.counts()?;
        let total = self.counts(T)?;
        if n[10] != u64::from(total.objects) || n[11] != total.bytes {
            return Err(Error::IntegrityFailure);
        }
        Ok(l)
    }
    /// Called under Store.write. The hold/debit and publication transition use
    /// the very same durable batch; term expiry cannot remove this reservation.
    pub(super) fn publication_fund_batch(
        &self,
        batch: &mut WriteBatch,
        funding: super::publication::Funding,
    ) -> Result<()> {
        let mut ledger = self.ledger()?;
        ledger.publication = funding;
        self.budget(&ledger)?;
        batch.put(super::publication::FUNDING, funding.encode());
        batch.put(ACCOUNTING, encode_counts(ledger.counts()?));
        Ok(())
    }
    /// Construct only inside one locked audit (or immutable unopened-state
    /// audit). Historical closures may share this view; live checks never do.
    pub(super) fn historical_protection_audit(&self) -> Result<HistoricalProtectionAudit> {
        Ok(HistoricalProtectionAudit {
            ledger: self.ledger()?,
        })
    }
    /// Read-only S12e bridge into the actual retained S10 ledger. Caller holds
    /// the existing Store mutation mutex (or is performing unopened-state audit).
    /// Original membership/association is immutable; only the latest funded term
    /// may change through the existing S10 renewal protocol.
    pub(super) fn retained_protection(
        &self,
        grant: &Id,
        request: &Id,
        current: bool,
    ) -> Result<Protected> {
        let ledger = self.ledger()?;
        let original = ledger
            .sets
            .get(&key(b'P', &[grant, request]))
            .ok_or(Error::Denied)?;
        let latest = ledger.latest(original);
        if current {
            latest.current_at(self.now(&ledger)?)?;
        }
        Ok(latest.clone())
    }
    /// Validate one closure against one freshly reconstructed ledger. The
    /// ledger is confined to this call; authorizing callers still hold
    /// Store.write, and an unlocked precheck still requires its locked recheck.
    /// Keep each reference's checks in order, including currentness and the
    /// caller's membership checks, before examining the next reference.
    pub(super) fn with_retained_protections(
        &self,
        references: &[[u8; 64]],
        current: bool,
        mut check: impl FnMut(&Protected) -> Result<()>,
    ) -> Result<()> {
        if references.is_empty() {
            return Ok(());
        }
        let ledger = self.ledger()?;
        let mut floor = None;
        for raw in references {
            let grant: Id = raw[..32].try_into().map_err(|_| Error::Invalid)?;
            let request: Id = raw[32..].try_into().map_err(|_| Error::Invalid)?;
            let original = ledger
                .sets
                .get(&key(b'P', &[&grant, &request]))
                .ok_or(Error::Denied)?;
            let latest = ledger.latest(original);
            if current {
                latest.current_at(self.now_with_floor(&ledger, &mut floor)?)?;
            }
            check(latest)?;
        }
        Ok(())
    }
    /// Reuse only the completed audit in one write-locked read-only request.
    /// Current time and the latest protection term remain live checks.
    pub(super) fn with_audited_current_protections(
        &self,
        audit: &HistoricalProtectionAudit,
        references: &[[u8; 64]],
        mut check: impl FnMut(&Protected) -> Result<()>,
    ) -> Result<()> {
        let mut floor = None;
        audit.visit(references, |protected| {
            protected.current_at(self.now_with_floor(&audit.ledger, &mut floor)?)?;
            check(protected)
        })
    }
    // The caller has just checked every physical O/I/R association in the
    // same immutable Store audit. Only that call may provide this metadata.
    pub(super) fn admission_audit(
        &self,
        associations: &super::AuditedAssociations,
    ) -> Result<Option<HistoricalProtectionAudit>> {
        if !self.funded() {
            return Ok(None);
        }
        self.ledger_with_receipts(|object| {
            associations
                .get(object)
                .map(|(receipt, _)| receipt.clone())
                .ok_or(Error::IntegrityFailure)
        })
        .map(|ledger| Some(HistoricalProtectionAudit { ledger }))
        .map_err(|_| Error::IntegrityFailure)
    }
    fn persist(&self, mut batch: WriteBatch, l: &Ledger, kind: u8) -> Result<()> {
        self.budget(l)
            .map_err(|error| admission_failure("BUDGET", error))?;
        batch.put(ACCOUNTING, encode_counts(l.counts()?));
        #[cfg(test)]
        if let Some(h) = &self.hook {
            h(match kind {
                3 | 4 => super::super::Stage::BeforeProtect,
                2 if self.config.catalog.is_some() => super::super::Stage::BeforeBatch,
                _ => super::super::Stage::BeforeReserve,
            })?;
        }
        self.db
            .write_opt(batch, &durability())
            .map_err(|_| admission_failure("DB_COMMIT", Error::PersistenceUncertain))?;
        self.metrics.add(metric::SYNC_BATCH, 1);
        self.catalog_committed(kind)
            .map_err(|error| admission_failure("CATALOG_COMMIT", error))?;
        #[cfg(test)]
        if let Some(h) = &self.hook {
            h(match kind {
                3 | 4 => super::super::Stage::AfterProtectSync,
                _ => super::super::Stage::AfterReserveSync,
            })?;
        }
        self.audit_inner()
            .map_err(|error| admission_failure("POST_COMMIT_AUDIT", error))?;
        if self
            .required(ACCOUNTING, 128)
            .map_err(|error| admission_failure("ACCOUNTING_READBACK", error))?
            != encode_counts(l.counts()?)
        {
            return Err(admission_failure(
                "ACCOUNTING_READBACK_MISMATCH",
                Error::PersistenceUncertain,
            ));
        }
        self.metrics.add(metric::READBACK, 1);
        Ok(())
    }
    fn new_admission(&self, l: &mut Ledger, now: u64) -> Result<()> {
        if l.drain != 0 {
            return Err(Error::Busy);
        }
        if now >= self.fc()?.policy.new_admission_until {
            l.drain = now;
            let mut b = WriteBatch::default();
            b.put(DRAIN, now.to_be_bytes());
            self.persist(b, l, 0)?;
            return Err(Error::Busy);
        }
        self.check_host_admission_disk()?;
        Ok(())
    }
    fn saved(&self, bytes: &[u8], k: &[u8], max: usize) -> Result<Vec<u8>> {
        self.barrier()
            .map_err(|error| admission_failure("RETAINED_BARRIER", error))?;
        if self
            .required(k, max)
            .map_err(|error| admission_failure("RETAINED_READBACK", error))?
            != bytes
        {
            return Err(admission_failure(
                "RETAINED_READBACK_MISMATCH",
                Error::PersistenceUncertain,
            ));
        }
        self.metrics.add(metric::EXACT_RETRY, 1);
        self.metrics.add(metric::READBACK, 1);
        Ok(bytes.to_vec())
    }
    pub fn handle10(&self, h: &Header10, body: &[u8]) -> Result<Vec<u8>> {
        self.authorize10(&h.permission)?;
        if !matches!(
            (h.op, h.permission.fields.right),
            (1 | 2 | 6, 1) | (3, 2) | (4, 3) | (5, 2 | 3)
        ) {
            return Err(Error::Denied);
        }
        if body.len() != h.length {
            return Err(Error::Invalid);
        }
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        self.guarded(self.handle10_inner(h, body))
            .inspect_err(|error| {
                let operation = match h.op {
                    1 => "RESERVE",
                    2 => "PUT",
                    3 => "PROTECT",
                    4 => "RENEW",
                    5 => "RELEASE",
                    6 => "EXPIRE",
                    _ => "OTHER",
                };
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "S10_ADMISSION_FAILURE stage=HANDLE operation={operation} class={error:?}"
                );
            })
    }
    fn handle10_inner(&self, h: &Header10, body: &[u8]) -> Result<Vec<u8>> {
        self.handle10_inner_scoped(h, body, false)
    }
    fn handle10_inner_scoped(&self, h: &Header10, body: &[u8], migration: bool) -> Result<Vec<u8>> {
        // Every caller holds Store.write. The complete fresh audit already
        // reconstructs this ledger after authenticating every physical O/I/R
        // association. Copy only that ledger for this same locked request;
        // drop all audit borrows before mutation. Current authorization/time
        // checks below, later requests and the post-write audit remain fresh.
        let mut l = self
            .audit_inner_with(|_, _, audit| Ok(audit.ok_or(Error::Denied)?.ledger.clone()))
            .map_err(|error| admission_failure("HANDLE_AUDIT", error))?;
        let cap = &h.permission;
        let cf = &cap.fields;
        let policy = &self.fc()?.policy;
        let mut c = Cursor::new(body);
        match h.op {
            1 => {
                let object = c.id()?;
                let length = c.u32()?;
                let digest = c.id()?;
                let expires = c.u64()?;
                c.end()?;
                if length == 0 || length as usize > MAX_OBJECT {
                    return Err(Error::Invalid);
                }
                let k = key(b'V', &[&cf.grant, &h.request]);
                if let Some(r) = l.stages.get(&k) {
                    let t = &r.ticket.fields;
                    if t.object != object
                        || t.length != length
                        || t.digest != digest
                        || t.expires != expires
                    {
                        return Err(Error::ImmutableConflict);
                    }
                    self.saved(&r.encode(), &k, TICKET_LEN + 16)?;
                    return Ok(r.ticket.raw.clone());
                }
                if !migration {
                    self.migration_check_original_write()?;
                }
                self.enabled(&l, cap)?;
                let now = self.now(&l)?;
                self.new_admission(&mut l, now)?;
                if expires <= now
                    || expires
                        > now
                            .checked_add(policy.stage_lifetime)
                            .ok_or(Error::Invalid)?
                {
                    return Err(Error::Invalid);
                }
                let g = self
                    .config
                    .grants
                    .iter()
                    .find(|g| g.grant().id == cf.stage && g.grant().right == 1)
                    .ok_or(Error::Denied)?;
                if length > g.grant().max_object {
                    return Err(Error::Invalid);
                }
                if l.stages.values().any(|r| r.ticket.fields.object == object) {
                    return Err(Error::ImmutableConflict);
                }
                let ticket = self.signer.ticket(TicketFields {
                    namespace: cf.namespace,
                    account: cf.account,
                    policy: cf.policy,
                    stage: cf.grant,
                    request: h.request,
                    object,
                    digest,
                    generation: cf.generation,
                    length,
                    admitted_at: now,
                    expires,
                })?;
                let r = Reservation {
                    ticket: ticket.clone(),
                    materialized: 0,
                    expired: 0,
                };
                l.stages.insert(k.clone(), r.clone());
                let mut b = WriteBatch::default();
                b.put(k, r.encode());
                self.persist(b, &l, 1)?;
                self.metrics.add(metric::RESERVATION, 1);
                Ok(ticket.raw)
            }
            2 | 6 => {
                let ticket = Ticket::parse(c.take(TICKET_LEN)?, &self.signer.pin, &self.metrics)?;
                let t = &ticket.fields;
                if cf.right != 1
                    || t.stage != cf.grant
                    || t.request != h.request
                    || t.namespace != cf.namespace
                {
                    return Err(Error::Denied);
                }
                let k = key(b'V', &[&cf.grant, &h.request]);
                let r = l.stages.get(&k).ok_or(Error::Denied)?;
                if r.ticket.raw != ticket.raw {
                    return Err(Error::ImmutableConflict);
                }
                if h.op == 6 {
                    c.end()?;
                    if r.expired != 0 {
                        self.saved(&r.encode(), &k, TICKET_LEN + 16)?;
                        return Ok(ticket.raw);
                    }
                    if !migration {
                        self.migration_check_original_write()?;
                    }
                    self.enabled(&l, cap)?;
                    let now = self.now(&l)?;
                    if now < t.expires {
                        return Err(Error::Invalid);
                    }
                    let mut r = r.clone();
                    r.expired = now;
                    l.stages.insert(k.clone(), r.clone());
                    let mut b = WriteBatch::default();
                    b.put(k, r.encode());
                    self.persist(b, &l, 6)?;
                    if r.materialized == 0 {
                        self.metrics.add(metric::EXPIRED_HOLD, 1);
                    }
                    return Ok(ticket.raw);
                }
                let bytes = c.take(c.raw.len() - c.pos)?;
                if bytes.len() != t.length as usize || hash(bytes, &self.metrics) != t.digest {
                    return Err(Error::ImmutableConflict);
                }
                if r.materialized != 0 {
                    let (receipt, stored) = self.association(&t.object)?;
                    if Association::from_receipt(&receipt) != t.association() || stored != bytes {
                        return Err(Error::IntegrityFailure);
                    }
                    self.barrier()
                        .map_err(|error| admission_failure("PUT_RETRY_BARRIER", error))?;
                    let (again, _) = self
                        .association(&t.object)
                        .map_err(|error| admission_failure("PUT_RETRY_READBACK", error))?;
                    if again.bytes() != receipt.bytes() {
                        return Err(admission_failure(
                            "PUT_RETRY_READBACK_MISMATCH",
                            Error::PersistenceUncertain,
                        ));
                    }
                    self.metrics.add(metric::EXACT_RETRY, 1);
                    return Ok(receipt.bytes().to_vec());
                }
                if !migration && !self.migration_allow_admitted_completion(cf.grant, h.request)? {
                    self.migration_check_original_write()?;
                }
                self.enabled(&l, cap)?;
                let now = self.now(&l)?;
                if now >= t.expires || r.expired != 0 {
                    return Err(Error::Busy);
                }
                let old = self
                    .config
                    .grants
                    .iter()
                    .find(|g| g.grant().id == cf.stage && g.grant().right == 1)
                    .ok_or(Error::Denied)?;
                let mut b = WriteBatch::default();
                let (receipt, _) = self
                    .prepare_put(&mut b, old, h.request, t.object, bytes)
                    .map_err(|error| admission_failure("PUT_PREPARE", error))?;
                let mut r = r.clone();
                r.materialized = now;
                l.stages.insert(k.clone(), r.clone());
                b.put(k, r.encode());
                self.catalog_append(&mut b, 1, receipt.bytes())
                    .map_err(|error| admission_failure("PUT_CATALOG_APPEND", error))?;
                self.persist(b, &l, 2)?;
                let (read, stored) = self
                    .association(&t.object)
                    .map_err(|error| admission_failure("PUT_READBACK", error))?;
                if read.bytes() != receipt.bytes() || stored != bytes {
                    return Err(admission_failure(
                        "PUT_READBACK_MISMATCH",
                        Error::PersistenceUncertain,
                    ));
                }
                self.metrics.add(metric::MATERIALIZED, 1);
                Ok(read.bytes().to_vec())
            }
            3 => {
                let until = c.u64()?;
                let n = c.u8()? as usize;
                if !(1..=8).contains(&n) {
                    return Err(Error::Invalid);
                }
                let mut members = Vec::with_capacity(n);
                for _ in 0..n {
                    members.push(Association::read(&mut c)?);
                }
                c.end()?;
                canonical(&members)?;
                let k = key(b'P', &[&cf.grant, &h.request]);
                if let Some(r) = l.sets.get(&k) {
                    if r.fields.until != until || r.fields.members != members {
                        return Err(Error::ImmutableConflict);
                    }
                    return self.saved(&r.raw, &k, MAX_PROTECTED);
                }
                if !migration {
                    self.migration_check_original_write()?;
                }
                self.enabled(&l, cap)?;
                let now = self.now(&l)?;
                self.new_admission(&mut l, now)?;
                if until > policy.max_funded_until
                    || until.checked_sub(now).is_none_or(|x| x < policy.drain)
                {
                    return Err(Error::Invalid);
                }
                for a in &members {
                    if a.grant != cf.stage || a.generation != cf.generation {
                        return Err(Error::Denied);
                    }
                    let r = l
                        .stages
                        .get(&key(b'V', &[&a.grant, &a.request]))
                        .ok_or(Error::MissingObject)?;
                    if r.materialized == 0 {
                        return Err(Error::MissingObject);
                    }
                    if r.ticket.fields.association() != *a {
                        return Err(Error::ImmutableConflict);
                    }
                    // The pre-write audit authenticates the materialization. Its
                    // ticket stays unchanged; new sponsorship still passes
                    // today's grant, admission, term, funding and occupancy
                    // checks. No assurance is backdated to ticket expiry.
                    let (r, _) = self.association(&a.object)?;
                    if Association::from_receipt(&r) != *a {
                        return Err(Error::IntegrityFailure);
                    }
                }
                let units = set_units(&members)?;
                let charge = cost(units, now, until)?;
                let fields = ProtectedFields {
                    namespace: cf.namespace,
                    account: cf.account,
                    policy: cf.policy,
                    original_grant: cf.grant,
                    original_request: h.request,
                    operation_grant: cf.grant,
                    operation_request: h.request,
                    previous: [0; 32],
                    generation: cf.generation,
                    admitted_at: now,
                    recorded_at: now,
                    until,
                    charge,
                    units,
                    step: 0,
                    members,
                };
                let r = self.signer.protected(fields)?;
                l.sets.insert(k.clone(), r.clone());
                let mut b = WriteBatch::default();
                b.put(&k, &r.raw);
                for a in &r.fields.members {
                    b.put(key(b'M', &[&a.object, &cf.grant, &h.request]), [1]);
                }
                self.catalog_append(&mut b, 2, r.bytes())?;
                self.persist(b, &l, 3)?;
                self.metrics.add(metric::PROTECTED_SET, 1);
                self.metrics.add(metric::PROTECTED_MEMBER, n as u64);
                self.metrics.add(metric::UNITS_DEBIT, charge);
                Ok(r.raw)
            }
            4 => {
                let original_grant = c.id()?;
                let original_request = c.id()?;
                let previous = c.id()?;
                let until = c.u64()?;
                c.end()?;
                let k = key(b'E', &[&cf.grant, &h.request]);
                if let Some(r) = l.renewals.get(&k) {
                    let p = &r.fields;
                    if p.original_grant != original_grant
                        || p.original_request != original_request
                        || p.previous != previous
                        || p.until != until
                    {
                        return Err(Error::ImmutableConflict);
                    }
                    return self.saved(&r.raw, &k, MAX_PROTECTED);
                }
                if cf.set_request != original_request {
                    return Err(Error::Denied);
                }
                if !migration {
                    self.migration_check_original_write()?;
                }
                self.enabled(&l, cap)?;
                let now = self.now(&l)?;
                let origin = l
                    .sets
                    .get(&key(b'P', &[&original_grant, &original_request]))
                    .ok_or(Error::MissingObject)?;
                if origin.fields.members.iter().any(|a| a.grant != cf.stage) {
                    return Err(Error::Denied);
                }
                let prior = l.latest(origin);
                let p = &prior.fields;
                let charge = cost(p.units, p.until, until)?;
                if p.step >= 2
                    || previous != prior.body_identity(&self.metrics)
                    || now >= p.until
                    || until > policy.max_funded_until
                {
                    return Err(Error::Invalid);
                }
                let mut fields = p.clone();
                fields.operation_grant = cf.grant;
                fields.operation_request = h.request;
                fields.previous = previous;
                fields.recorded_at = now;
                fields.until = until;
                fields.charge = charge;
                fields.step += 1;
                let r = self.signer.protected(fields)?;
                l.renewals.insert(k.clone(), r.clone());
                let mut b = WriteBatch::default();
                b.put(k, &r.raw);
                self.catalog_append(&mut b, 3, r.bytes())?;
                self.persist(b, &l, 4)?;
                self.metrics.add(metric::RENEWAL, 1);
                self.metrics.add(metric::UNITS_DEBIT, charge);
                Ok(r.raw)
            }
            5 => {
                let grant = c.id()?;
                let request = c.id()?;
                c.end()?;
                let origin = l
                    .sets
                    .get(&key(b'P', &[&grant, &request]))
                    .ok_or(Error::MissingObject)?;
                if (cf.right == 2 && cf.grant != grant)
                    || (cf.right == 3
                        && (cf.set_request != request
                            || origin.fields.members.iter().any(|a| a.grant != cf.stage)))
                {
                    return Err(Error::Denied);
                }
                let latest = l.latest(origin);
                self.barrier()?;
                self.audit_inner()?;
                Ok(latest.raw.clone())
            }
            _ => Err(Error::Invalid),
        }
    }
    /// Invoked only through owner-local Control. Authorization and the exact
    /// original PUT complete in one batch; no pending permit can be transferred.
    pub(crate) fn complete_late_reservation(
        &self,
        permission: &Permission,
        raw_ticket: &[u8],
        bytes: &[u8],
        not_after: u64,
    ) -> Result<CompletedReservation> {
        self.authorize10(permission)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        self.guarded((|| {
            let mut l = self
                .audit_inner_with(|_, _, audit| Ok(audit.ok_or(Error::Denied)?.ledger.clone()))?;
            let ticket = Ticket::parse(raw_ticket, &self.signer.pin, &self.metrics)?;
            let t = ticket.fields();
            let cf = permission.fields();
            if cf.right != 1
                || t.namespace != cf.namespace
                || t.account != cf.account
                || t.policy != cf.policy
                || t.generation != cf.generation
                || t.stage != cf.grant
                || cf.stage != cf.grant
            {
                return Err(Error::Denied);
            }
            let vk = key(b'V', &[&t.stage, &t.request]);
            let ck = key(b'K', &[&t.stage, &t.request]);
            let original = l.stages.get(&vk).ok_or(Error::Denied)?.clone();
            if original.ticket.bytes() != raw_ticket
                || bytes.len() != t.length as usize
                || hash(bytes, &self.metrics) != t.digest
            {
                return Err(Error::ImmutableConflict);
            }
            if original.materialized != 0 {
                let certificate = l.completions.get(&ck).ok_or(Error::Denied)?.clone();
                let (receipt, stored) = self.association(&t.object)?;
                if stored != bytes {
                    return Err(Error::IntegrityFailure);
                }
                self.saved(certificate.bytes(), &ck, COMPLETION_LEN)?;
                let (again, _) = self.association(&t.object)?;
                if again.bytes() != receipt.bytes() {
                    return Err(Error::PersistenceUncertain);
                }
                return Ok(CompletedReservation {
                    receipt,
                    certificate,
                });
            }
            // Explicit EXPIRE released the occupancy. Its history cannot revive.
            if original.expired != 0 {
                return Err(Error::Denied);
            }
            self.enabled(&l, permission)?;
            if !self.migration_allow_admitted_completion(t.stage, t.request)? {
                self.migration_check_original_write()?;
            }
            let authorized_at = self.now(&l)?;
            let policy = &self.fc()?.policy;
            if authorized_at < t.expires
                || not_after <= authorized_at
                || not_after
                    > authorized_at
                        .checked_add(MAX_COMPLETION_SECONDS)
                        .ok_or(Error::Invalid)?
                || not_after > policy.max_funded_until
            {
                return Err(Error::Denied);
            }
            self.check_host_admission_disk()?;
            let grant = self
                .config
                .grants
                .iter()
                .find(|g| {
                    g.grant().id == cf.stage
                        && g.grant().right == 1
                        && g.grant().namespace == t.namespace
                        && g.grant().generation == t.generation
                })
                .ok_or(Error::Denied)?;
            if bytes.len() > grant.grant().max_object as usize {
                return Err(Error::Invalid);
            }
            let mut batch = WriteBatch::default();
            let (receipt, _) = self.prepare_put(&mut batch, grant, t.request, t.object, bytes)?;
            let materialized_at = self.now(&l)?;
            if materialized_at < authorized_at || materialized_at >= not_after {
                return Err(Error::Denied);
            }
            let certificate = self.signer.completion(CompletionFields {
                stage: t.stage,
                request: t.request,
                old_ticket_hash: hash(raw_ticket, &self.metrics),
                authorized_at,
                not_after,
                materialized_at,
                receipt_hash: hash(receipt.bytes(), &self.metrics),
            })?;
            let mut completed = original;
            completed.materialized = materialized_at;
            l.stages.insert(vk.clone(), completed.clone());
            l.completions.insert(ck.clone(), certificate.clone());
            batch.put(&vk, completed.encode());
            batch.put(&ck, certificate.bytes());
            self.catalog_append(&mut batch, 1, receipt.bytes())?;
            self.persist(batch, &l, 2)?;
            if self.required(&ck, COMPLETION_LEN)? != certificate.bytes() {
                return Err(Error::PersistenceUncertain);
            }
            let (read, stored) = self.association(&t.object)?;
            if read.bytes() != receipt.bytes() || stored != bytes {
                return Err(Error::PersistenceUncertain);
            }
            self.metrics.add(metric::MATERIALIZED, 1);
            Ok(CompletedReservation {
                receipt: read,
                certificate,
            })
        })())
    }
    /// Local administration only, with no refund/erase/re-enable operation.
    pub fn service_status(&self) -> Result<ServiceStatus> {
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        self.audit_inner()?;
        if !self.funded() {
            return Ok(ServiceStatus {
                funded: false,
                draining: false,
                retained_obligations: self.counts(T)?.objects != 0,
                admission_free_bytes: self.admission_free_bytes,
            });
        }
        let l = self.ledger()?;
        Ok(ServiceStatus {
            funded: true,
            draining: l.drain != 0,
            retained_obligations: !l.stages.is_empty()
                || !l.sets.is_empty()
                || !l.renewals.is_empty()
                || l.publication.transactions != 0
                || l.migration_spent != 0
                || self.migration_remaining_hold()? != (0, 0),
            admission_free_bytes: self.admission_free_bytes,
        })
    }
    /// Persist DRAINING without refund, erase, listener shutdown or re-enable.
    pub fn close_admission(&self) -> Result<()> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let mut l = self.ledger()?;
            if l.drain != 0 {
                return self.barrier();
            }
            self.migration_check_write()?;
            let now = self.now(&l)?;
            l.drain = now;
            let mut b = WriteBatch::default();
            b.put(DRAIN, now.to_be_bytes());
            self.persist(b, &l, 0)
        })())
    }
    pub fn disable_grant(&self, id: Id) -> Result<()> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            if !self.fc()?.permissions.iter().any(|p| p.fields.grant == id) {
                return Err(Error::Denied);
            }
            let mut l = self.ledger()?;
            if l.disabled.contains_key(&id) {
                return self.barrier();
            }
            self.migration_check_write()?;
            let now = self.now(&l)?;
            l.disabled.insert(id, now);
            let mut b = WriteBatch::default();
            b.put(key(b'D', &[&id]), now.to_be_bytes());
            self.persist(b, &l, 0)
        })())
    }
    pub fn close_completed(&self) -> Result<()> {
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.audit_inner()?;
        let l = self.ledger()?;
        if !l.stages.is_empty() || !l.sets.is_empty() {
            return Err(Error::Busy);
        }
        Err(Error::Denied)
    }
    #[cfg(test)]
    pub fn admission_oracle(&self) -> Result<[u64; 16]> {
        let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.audit_inner()?;
        self.ledger()?.counts()
    }
    #[cfg(test)]
    pub fn test_permission(&self, f: PermissionFields) -> Result<Permission> {
        self.signer.permission(f)
    }
}
#[cfg(test)]
pub fn corrupt_funded_stopped(root: &Path, missing_dependency: bool) -> Result<()> {
    private_root(root)?;
    verify_db_files(&root.join("db"))?;
    let db = DB::open(&options(false), root.join("db")).map_err(|_| Error::StorageUnavailable)?;
    let mut b = WriteBatch::default();
    if missing_dependency {
        let mut it = db.raw_iterator();
        it.seek(b"M\x01");
        if !it.valid() || it.key().unwrap()[0] != b'M' {
            return Err(Error::IntegrityFailure);
        }
        b.delete(it.key().unwrap());
    } else {
        b.put(ACCOUNTING, [0u8; 128]);
    }
    db.write_opt(b, &durability())
        .map_err(|_| Error::PersistenceUncertain)
}

pub(super) fn initial_counts() -> Vec<u8> {
    encode_counts(Ledger::default().counts().expect("empty ledger"))
}

impl Store {
    /// Called only under Store.write. Migration storage is charged by the same
    /// sponsored policy and updates the independently reconstructed ledger.
    /// Reserve no new obligation unless the unchanged S10 service can complete
    /// the declared import and protect all outstanding local associations.
    pub(super) fn migration_preflight_service(
        &self,
        new_objects: u64,
        new_bytes: u64,
        until: u64,
        control_charge: u64,
    ) -> Result<()> {
        let ledger = self.ledger()?;
        let funded = self.fc()?;
        let policy = &funded.policy;
        let counts = ledger.counts()?;
        let now = self.now(&ledger)?;
        let add = |a: u64, b: u64| a.checked_add(b).ok_or(Error::Busy);
        if until <= now
            || until > policy.max_funded_until
            || until.checked_sub(now).is_none_or(|n| n < policy.drain)
            || new_objects == 0 && new_bytes != 0
            || new_objects != 0 && new_bytes < new_objects
            || add(counts[0], new_objects)? > policy.lifetime_reservations
        {
            return Err(Error::Busy);
        }

        let mut stages = 0u64;
        let mut qualified = 0u64;
        let mut available_bytes = 0u64;
        for grant in self.config.grants.iter().filter(|g| g.grant().right == 1) {
            let grant = grant.grant();
            stages = add(stages, 1)?;
            // The importer advances through configured PUT grants. Every
            // such grant must support an arbitrary admitted object and its
            // subsequent genuine protection, including nonqualified grants.
            let protection = funded.permissions.iter().any(|cap| {
                cap.fields.right == 2
                    && cap.fields.stage == grant.id
                    && cap.fields.generation == grant.generation
                    && !ledger.disabled.contains_key(&cap.fields.grant)
            });
            if new_objects != 0
                && (grant.max_object as usize != self.fc()?.policy.capacity.max_object()
                    || !protection)
            {
                return Err(Error::Busy);
            }
            let occupied = ledger
                .stages
                .values()
                .filter(|row| row.ticket.fields.stage == grant.id)
                .try_fold((0u64, 0u64), |(objects, bytes), row| {
                    Ok::<_, Error>((
                        add(objects, 1)?,
                        add(bytes, u64::from(row.ticket.fields.length))?,
                    ))
                })?;
            let free_objects = u64::from(grant.max_objects)
                .checked_sub(occupied.0)
                .ok_or(Error::Busy)?;
            let free_bytes = grant.max_bytes.checked_sub(occupied.1).ok_or(Error::Busy)?;
            if new_objects != 0 && free_objects >= new_objects {
                qualified = add(qualified, 1)?;
                available_bytes = add(available_bytes, free_bytes)?;
            }
        }
        if new_objects != 0 {
            // Each qualified grant has enough object slots for the entire
            // envelope, so it cannot fill by object count before completion.
            // Monotonic next-fit can strand at most MAX_OBJECT-1 bytes at each
            // earlier qualified grant. Other grants can only reduce the demand.
            let waste = qualified
                .saturating_sub(1)
                .checked_mul(policy.capacity.max_object() as u64 - 1)
                .ok_or(Error::Busy)?;
            if qualified == 0
                || available_bytes
                    .checked_sub(waste)
                    .is_none_or(|n| n < new_bytes)
            {
                return Err(Error::Busy);
            }
        }

        // Existing short coverage is not silently upgraded or counted as
        // funded through a later horizon. Exact existing retries bypass this
        // new-obligation preflight in the migration state machine.
        if ledger
            .sets
            .values()
            .any(|set| ledger.latest(set).fields.until < until)
        {
            return Err(Error::Busy);
        }
        let mut members = new_objects;
        let mut bytes = new_bytes;
        // sum ceil(length/1024) <= floor((bytes+1023*objects)/1024).
        let mut kib = add(new_bytes, new_objects.checked_mul(1023).ok_or(Error::Busy)?)? / 1024;
        for row in ledger.stages.values().filter(|row| {
            (row.materialized != 0 || row.expired == 0)
                && !ledger.retained(&row.ticket.fields.object)
        }) {
            if row.ticket.fields.expires <= now
                || !funded.permissions.iter().any(|cap| {
                    cap.fields.right == 2
                        && cap.fields.stage == row.ticket.fields.stage
                        && cap.fields.generation == row.ticket.fields.generation
                        && !ledger.disabled.contains_key(&cap.fields.grant)
                })
            {
                return Err(Error::Busy);
            }
            members = add(members, 1)?;
            let length = u64::from(row.ticket.fields.length);
            bytes = add(bytes, length)?;
            kib = add(kib, length.div_ceil(1024))?;
        }
        // Full global staging batches are flushed even when their members
        // span PUT grants. Each batch creates at most one partial set per
        // grant (or several full sets if the policy permits larger batches).
        // Pending tickets keep their existing staging reservation throughout.
        let slots = policy
            .stage_objects
            .checked_sub(counts[1])
            .ok_or(Error::Busy)?;
        let stage_bytes = policy
            .stage_bytes
            .checked_sub(counts[2])
            .ok_or(Error::Busy)?;
        let batch = slots
            .min(stage_bytes / policy.capacity.max_object() as u64)
            .min(8);
        let groups = if members == 0 {
            0
        } else if new_objects == 0 {
            // Source obligations are already admitted: materializing a
            // captured ticket swaps pending for unprotected occupancy without
            // increasing staging. One final flush covers the whole pool.
            members.div_ceil(8).checked_mul(stages).ok_or(Error::Busy)?
        } else {
            if batch == 0 || stages == 0 {
                return Err(Error::Busy);
            }
            members
                .div_ceil(batch)
                .checked_mul(stages)
                .ok_or(Error::Busy)?
        };
        if add(counts[5], groups)? > policy.protected_sets
            || add(counts[6], members)? > policy.protected_members
            || add(counts[7], bytes)? > policy.protected_bytes
            || groups != 0 && (ledger.drain != 0 || now >= policy.new_admission_until)
        {
            return Err(Error::Busy);
        }
        let protection_charge = if groups == 0 {
            0
        } else {
            cost(add(add(groups, members)?, kib)?, now, until).map_err(|_| Error::Busy)?
        };
        if add(add(counts[8], control_charge)?, protection_charge)? > policy.prepaid {
            return Err(Error::Busy);
        }
        Ok(())
    }
    pub(super) fn migration_pending_allocation(&self) -> Result<(u64, u64)> {
        let counts = self.ledger()?.counts()?;
        Ok((counts[1], counts[2]))
    }
    pub(super) fn migration_charge(&self, batch: &mut WriteBatch, charge: u64) -> Result<()> {
        let mut ledger = self.ledger()?;
        ledger.migration_spent = ledger
            .migration_spent
            .checked_add(charge)
            .ok_or(Error::Invalid)?;
        self.budget(&ledger)?;
        batch.put(
            super::migration::SPENT_KEY,
            ledger.migration_spent.to_be_bytes(),
        );
        batch.put(ACCOUNTING, encode_counts(ledger.counts()?));
        Ok(())
    }
    pub(super) fn migration_materialize(
        &self,
        intent: Id,
        source: &Receipt,
        bytes: &[u8],
        mapping_key: Vec<u8>,
        until: u64,
    ) -> Result<Receipt> {
        let object = source.fields().object;
        if let Some(_) = self.read(&key(b'O', &[&self.config.namespace, &object]), MAX_OBJECT)? {
            let (receipt, stored) = self.association(&object)?;
            if stored != bytes || receipt.fields().digest != source.fields().digest {
                return Err(Error::ImmutableConflict);
            }
            let mut map = intent.to_vec();
            super::migration::put_blob(&mut map, source.bytes())?;
            super::migration::put_blob(&mut map, receipt.bytes())?;
            let mut batch = WriteBatch::default();
            batch.put(mapping_key, map);
            self.migration_check_batch(&batch)?;
            self.db
                .write_opt(batch, &durability())
                .map_err(|_| Error::PersistenceUncertain)?;
            self.barrier()?;
            return Ok(receipt);
        }
        let mut ledger = self.ledger()?;
        let counts = ledger.counts()?;
        let policy = &self.fc()?.policy;
        if counts[1]
            .checked_add(counts[3])
            .and_then(|n| n.checked_add(1))
            .is_none_or(|n| n > policy.stage_objects)
            || counts[2]
                .checked_add(counts[4])
                .and_then(|n| n.checked_add(bytes.len() as u64))
                .is_none_or(|n| n > policy.stage_bytes)
        {
            // A global eight-object staging batch may contain several grant
            // partials. Protect those genuine associations before admitting
            // another object instead of waiting for eight in one grant.
            self.migration_protect(intent, until, true)?;
            ledger = self.ledger()?;
            let counts = ledger.counts()?;
            if counts[1]
                .checked_add(counts[3])
                .and_then(|n| n.checked_add(1))
                .is_none_or(|n| n > policy.stage_objects)
                || counts[2]
                    .checked_add(counts[4])
                    .and_then(|n| n.checked_add(bytes.len() as u64))
                    .is_none_or(|n| n > policy.stage_bytes)
            {
                return Err(Error::Busy);
            }
        }
        let now = self.now(&ledger)?;
        let policy = self.fc()?.policy.clone();
        let add = |left: u64, right: u64| left.checked_add(right).ok_or(Error::Busy);
        let grants = self
            .config
            .grants
            .iter()
            .filter(|grant| grant.grant().right == 1)
            .collect::<Vec<_>>();
        // Backfilling an earlier grant with later small objects repeatedly
        // splits global staging flushes into disjoint partial protection sets.
        // Prefer monotonic progress using durable copy-request associations.
        // Most existing-object mappings, other intents and pending tickets do
        // not move this hint. A caller can deliberately choose the same request
        // for an earlier ordinary PUT, so the hint cannot justify skipping an
        // earlier full-object slot or refusing an otherwise fitting tail. The
        // atomic O/I/R, V ticket and mapping need no new persistent cursor row.
        let mut first = 0;
        for row in ledger.stages.values() {
            let fields = &row.ticket.fields;
            if row.materialized == 0
                || fields.request != super::migration::copy_request(&intent, &fields.object)
            {
                continue;
            }
            let (receipt, _) = self.association(&fields.object)?;
            if self.migration_has_copy_mapping(&intent, &receipt)? {
                let index = grants
                    .iter()
                    .position(|grant| grant.grant().id == fields.stage)
                    .ok_or(Error::IntegrityFailure)?;
                first = first.max(index);
            }
        }
        let mut available = Vec::new();
        for grant in &grants {
            let occupied = ledger
                .stages
                .values()
                .filter(|row| row.ticket.fields.stage == grant.grant().id)
                .try_fold((0u64, 0u64), |(count, length), row| {
                    Ok::<_, Error>((
                        add(count, 1)?,
                        add(length, u64::from(row.ticket.fields.length))?,
                    ))
                })?;
            available.push((
                u64::from(grant.grant().max_objects).saturating_sub(occupied.0),
                grant.grant().max_bytes.saturating_sub(occupied.1),
            ));
        }
        let max_object = self.fc()?.policy.capacity.max_object() as u64;
        if let Some(index) = available[..first]
            .iter()
            .position(|(objects, bytes)| *objects != 0 && *bytes >= max_object)
        {
            first = index;
        }
        // Skipped tails are each smaller than MAX_OBJECT, exactly as charged
        // by the unchanged packing bound. If later grants cannot fit, retain
        // the ordinary allocator's ability to use an earlier tail, including
        // the last qualified grant when a later unqualified grant is full.
        let index = (first..grants.len())
            .chain(0..first)
            .find(|index| available[*index].0 != 0 && available[*index].1 >= bytes.len() as u64)
            .ok_or(Error::Busy)?;
        let grant = grants[index].clone();
        let request = super::migration::copy_request(&intent, &object);
        let ticket = self.signer.ticket(TicketFields {
            namespace: self.config.namespace,
            account: policy.account,
            policy: policy.id,
            stage: grant.grant().id,
            request,
            object,
            digest: source.fields().digest,
            generation: grant.grant().generation,
            length: source.fields().length,
            admitted_at: now,
            expires: now
                .checked_add(policy.stage_lifetime)
                .ok_or(Error::Invalid)?,
        })?;
        let mut batch = WriteBatch::default();
        let (receipt, _) = self.prepare_put(&mut batch, &grant, request, object, bytes)?;
        let reservation = Reservation {
            ticket,
            materialized: now,
            expired: 0,
        };
        let reservation_key = key(b'V', &[&grant.grant().id, &request]);
        ledger
            .stages
            .insert(reservation_key.clone(), reservation.clone());
        batch.put(reservation_key, reservation.encode());
        self.catalog_append(&mut batch, 1, receipt.bytes())?;
        let mut map = intent.to_vec();
        super::migration::put_blob(&mut map, source.bytes())?;
        super::migration::put_blob(&mut map, receipt.bytes())?;
        batch.put(mapping_key, map);
        self.budget_with_migration_credit(&ledger, (1, bytes.len() as u64))?;
        batch.put(ACCOUNTING, encode_counts(ledger.counts()?));
        self.migration_check_batch(&batch)?;
        self.db
            .write_opt(batch, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        self.metrics.add(metric::SYNC_BATCH, 1);
        self.barrier()?;
        self.audit_inner()?;
        let (readback, stored) = self.association(&object)?;
        if stored != bytes || readback.bytes() != receipt.bytes() {
            return Err(Error::PersistenceUncertain);
        }
        Ok(receipt)
    }
    /// Form genuine funded S10 protection sets from imported local associations.
    /// At most eight members per set, grouped by the existing immutable stage.
    pub(super) fn migration_protect(&self, intent: Id, until: u64, all: bool) -> Result<()> {
        let ledger = self.ledger()?;
        let mut groups: BTreeMap<Id, Vec<Association>> = BTreeMap::new();
        for row in ledger.stages.values() {
            if row.materialized == 0 || ledger.retained(&row.ticket.fields.object) {
                continue;
            }
            let (receipt, _) = self.association(&row.ticket.fields.object)?;
            groups
                .entry(receipt.fields().put_grant)
                .or_default()
                .push(Association::from_receipt(&receipt));
        }
        for (stage, mut members) in groups {
            members.sort_by_key(|a| a.object);
            for chunk in members.chunks(8) {
                if !all && chunk.len() < 8 {
                    continue;
                }
                let cap = self
                    .fc()?
                    .permissions
                    .iter()
                    .find(|cap| {
                        cap.fields.right == 2
                            && cap.fields.stage == stage
                            && cap.fields.generation == chunk[0].generation
                            && !ledger.disabled.contains_key(&cap.fields.grant)
                    })
                    .ok_or(Error::Denied)?
                    .clone();
                let mut seed = b"PNDR-S13-COPY-PROTECTION\x01".to_vec();
                seed.extend(intent);
                for member in chunk {
                    member.encode(&mut seed);
                }
                let request = super::migration::wire::digest(&seed);
                let mut body = until.to_be_bytes().to_vec();
                body.push(chunk.len() as u8);
                for member in chunk {
                    member.encode(&mut body);
                }
                let header = Header10 {
                    op: 3,
                    permission: cap,
                    request,
                    length: body.len(),
                };
                self.handle10_inner_scoped(&header, &body, true)?;
            }
        }
        Ok(())
    }
    pub(super) fn migration_admission_inner(&self, raw: &[u8]) -> Result<Vec<u8>> {
        if raw.len() < 4 + HEADER {
            return Err(Error::Invalid);
        }
        let declared =
            u32::from_be_bytes(raw[..4].try_into().map_err(|_| Error::Invalid)?) as usize;
        if declared != raw.len() - 4 {
            return Err(Error::Invalid);
        }
        let header = Header10::parse(declared, &raw[4..4 + HEADER], &self.pin(), &self.metrics)?;
        self.authorize10(&header.permission)?;
        self.handle10_inner_scoped(&header, &raw[4 + HEADER..], true)
    }
}

impl Store {
    pub(super) fn migration_import_protected(
        &self,
        objects: &BTreeSet<Id>,
        until: u64,
    ) -> Result<()> {
        let ledger = self.ledger()?;
        for object in objects {
            let covering = ledger
                .sets
                .values()
                .find(|set| set.fields.members.iter().any(|a| &a.object == object))
                .ok_or(Error::Denied)?;
            if ledger.latest(covering).fields.until < until {
                return Err(Error::Denied);
            }
        }
        Ok(())
    }
}

impl Store {
    pub(super) fn migration_exact_completion(&self, raw: &[u8]) -> Result<bool> {
        if raw.len() < 4 + HEADER {
            return Err(Error::Invalid);
        }
        let declared =
            u32::from_be_bytes(raw[..4].try_into().map_err(|_| Error::Invalid)?) as usize;
        let header = Header10::parse(declared, &raw[4..4 + HEADER], &self.pin(), &self.metrics)?;
        if !matches!(header.op, 1 | 2) {
            return Ok(false);
        }
        self.authorize10(&header.permission)?;
        if header.op == 1 {
            // This only admits an existing pre-DRAIN reservation to S10's
            // immutable full-body comparison and saved-ticket return.
            self.migration_allow_admitted_reservation(
                header.permission.fields.grant,
                header.request,
            )
        } else {
            self.migration_allow_admitted_completion(header.permission.fields.grant, header.request)
        }
    }
}

#[cfg(test)]
mod capacity_tests {
    use super::*;

    #[test]
    fn readonly_funding_parser_preserves_signatures_and_rejects_wrong_service_pin() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[71; 32], [72; 32], metrics.clone()).unwrap();
        let grant = signer
            .capability(Grant {
                capacity: Capacity::Legacy,
                namespace: [73; 32],
                id: [74; 32],
                right: 1,
                max_object: 65536,
                max_bytes: 1048576,
                max_objects: 16,
                generation: 1,
            })
            .unwrap();
        let policy = Policy::laboratory([75; 32], [76; 32]);
        let permissions = (1..=3)
            .map(|right| {
                signer
                    .permission(PermissionFields {
                        namespace: grant.grant().namespace,
                        grant: if right == 1 {
                            grant.grant().id
                        } else {
                            [80 + right; 32]
                        },
                        account: policy.account,
                        policy: policy.id,
                        stage: grant.grant().id,
                        set_request: [0; 32],
                        generation: 1,
                        right,
                    })
                    .unwrap()
            })
            .collect();
        let raw = FundedConfig {
            policy: policy.clone(),
            permissions,
        }
        .encode();
        let original =
            FundedConfig::parse(&raw, &signer, &[grant.clone()], Limits::default(), &metrics)
                .unwrap();
        let readonly = FundedConfig::parse_with_pin(
            &raw,
            &signer.pin,
            &[grant.clone()],
            Limits::default(),
            &metrics,
        )
        .unwrap();
        assert_eq!(readonly.encode(), original.encode());
        let other = ServiceSigner::from_seed(&[91; 32], [72; 32], metrics.clone()).unwrap();
        assert!(
            FundedConfig::parse_with_pin(
                &raw,
                &other.pin,
                &[grant.clone()],
                Limits::default(),
                &metrics
            )
            .is_err()
        );
        let mut changed = raw;
        *changed.last_mut().unwrap() ^= 1;
        assert!(
            FundedConfig::parse_with_pin(
                &changed,
                &signer.pin,
                &[grant],
                Limits::default(),
                &metrics
            )
            .is_err()
        );
    }

    #[test]
    fn s21_funded_profile_authenticates_exact_reserve_and_horizon() {
        let limits = Limits {
            objects: 256,
            bytes: 17 * 1048576,
        };
        let policy = Policy::s21_laboratory([1; 32], [2; 32]);
        policy.validate(limits).unwrap();
        assert_eq!(
            policy.prepaid,
            32_000_000 + 2 * cost(S21_MIGRATION_UNITS, 1, 1000).unwrap()
        );
        assert_eq!(policy.new_admission_until, 980);
        assert_eq!(
            policy.new_admission_until + policy.drain,
            policy.max_funded_until
        );
        assert_eq!(policy.max_funded_until, 1000);
        let mut bytes = Vec::new();
        policy.encode(&mut bytes);
        assert_eq!(&bytes[..9], b"PNDRS10F\x03");
        assert_eq!(&bytes[9..41], Policy::s21_laboratory_identity());
        let mut cursor = Cursor::new(&bytes);
        let parsed = Policy::read(&mut cursor).unwrap();
        cursor.end().unwrap();
        parsed.validate(limits).unwrap();
        assert!(parsed.is_s21_laboratory());
        assert_eq!(parsed.numbers(), policy.numbers());
        let mut changed = policy.clone();
        changed.prepaid += 1;
        assert!(changed.validate(limits).is_err());
        changed = policy.clone();
        changed.new_admission_until = 981;
        assert!(changed.validate(limits).is_err());
        changed = policy.clone();
        changed.profile = FundedProfile::S18LabV1;
        assert!(changed.validate(limits).is_err());
        changed = policy.clone();
        changed.capacity = Capacity::Legacy;
        assert!(changed.validate(limits).is_err());
        let mut downgraded = bytes.clone();
        downgraded[8] = 2;
        downgraded[9..41].copy_from_slice(&Capacity::S18LabV1.identity());
        let mut cursor = Cursor::new(&downgraded);
        assert!(Policy::read(&mut cursor).unwrap().validate(limits).is_err());
        let mut unknown = bytes.clone();
        unknown[9] ^= 1;
        assert!(Policy::read(&mut Cursor::new(&unknown)).is_err());
        unknown = bytes;
        unknown[8] = 4;
        assert!(Policy::read(&mut Cursor::new(&unknown)).is_err());
        assert!(policy.validate(Limits::default()).is_err());
    }

    #[test]
    fn legacy_policy_bytes_and_reservation_ceiling_are_unchanged() {
        let mut policy = Policy::laboratory([1; 32], [2; 32]);
        let mut raw = Vec::new();
        policy.encode(&mut raw);
        assert_eq!(raw.len(), 9 + 64 + 16 * 8);
        assert_eq!(&raw[..9], b"PNDRS10F\x01");
        let mut cursor = Cursor::new(&raw);
        let parsed = Policy::read(&mut cursor).unwrap();
        cursor.end().unwrap();
        assert_eq!(parsed.capacity, Capacity::Legacy);
        assert_eq!(parsed.numbers(), policy.numbers());
        policy.lifetime_reservations = 129;
        assert!(policy.validate(Limits::default()).is_err());
    }

    #[test]
    fn s18_policy_requires_version_profile_and_exact_finite_quotas() {
        let limits = Limits {
            objects: 256,
            bytes: 17 * 1048576,
        };
        let policy = Policy::s18_laboratory([1; 32], [2; 32]);
        policy.validate(limits).unwrap();
        assert!(policy.validate(Limits::default()).is_err());
        let mut raw = Vec::new();
        policy.encode(&mut raw);
        assert_eq!(&raw[..9], b"PNDRS10F\x02");
        assert_eq!(&raw[9..41], Capacity::S18LabV1.identity());
        let mut cursor = Cursor::new(&raw);
        let parsed = Policy::read(&mut cursor).unwrap();
        cursor.end().unwrap();
        parsed.validate(limits).unwrap();
        assert_eq!(parsed.capacity, Capacity::S18LabV1);
        assert_eq!(parsed.numbers(), policy.numbers());
        let mut changed = policy.clone();
        changed.lifetime_reservations += 1;
        assert!(changed.validate(limits).is_err());
        changed = policy.clone();
        changed.stage_objects += 1;
        assert!(changed.validate(limits).is_err());
        changed = policy.clone();
        changed.max_funded_until += 1;
        assert!(changed.validate(limits).is_err());
        raw[9] ^= 1;
        assert!(Policy::read(&mut Cursor::new(&raw)).is_err());
        raw[9] ^= 1;
        raw[8] = 1;
        let downgraded = (|| -> Result<()> {
            let mut c = Cursor::new(&raw);
            let p = Policy::read(&mut c)?;
            c.end()?;
            p.validate(limits)
        })();
        assert!(downgraded.is_err());
    }
}

#[cfg(test)]
mod request_timing_tests {
    use super::*;
    #[test]
    fn signed_actual_ticket_time_preserves_exact_request_and_original_expiry() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[31; 32], [32; 32], metrics.clone()).unwrap();
        let planned = TicketFields {
            namespace: [1; 32],
            account: [2; 32],
            policy: [3; 32],
            stage: [4; 32],
            request: [5; 32],
            object: [6; 32],
            digest: [7; 32],
            generation: 1,
            length: 2048,
            admitted_at: 100,
            expires: 140,
        };
        let mut actual = planned.clone();
        actual.admitted_at = 102;
        let signed = signer.ticket(actual.clone()).unwrap();
        assert!(Ticket::verify(signed.bytes(), &signer.pin, &planned, &metrics).is_err());
        assert!(
            Ticket::verify_request_timing(signed.bytes(), &signer.pin, &planned, 103, &metrics)
                .is_ok()
        );
        assert!(
            Ticket::verify_request_timing(signed.bytes(), &signer.pin, &planned, 101, &metrics)
                .is_err()
        );
        assert!(
            Ticket::verify_request_timing(signed.bytes(), &signer.pin, &planned, 140, &metrics)
                .is_err()
        );
        assert!(
            Ticket::verify_retained_request_timing(
                signed.bytes(),
                &signer.pin,
                &planned,
                200,
                &metrics
            )
            .is_ok()
        );
        let mut changed = actual.clone();
        changed.expires = 141;
        assert!(
            Ticket::verify_request_timing(
                signer.ticket(changed).unwrap().bytes(),
                &signer.pin,
                &planned,
                103,
                &metrics
            )
            .is_err()
        );
        let mut changed = actual.clone();
        changed.object = [8; 32];
        assert!(
            Ticket::verify_request_timing(
                signer.ticket(changed).unwrap().bytes(),
                &signer.pin,
                &planned,
                103,
                &metrics
            )
            .is_err()
        );
        let mut changed = actual;
        changed.admitted_at = 99;
        assert!(
            Ticket::verify_request_timing(
                signer.ticket(changed).unwrap().bytes(),
                &signer.pin,
                &planned,
                103,
                &metrics
            )
            .is_err()
        );
        let mut tampered = signed.bytes().to_vec();
        *tampered.last_mut().unwrap() ^= 1;
        assert!(
            Ticket::verify_request_timing(&tampered, &signer.pin, &planned, 103, &metrics).is_err()
        );
    }
    #[test]
    fn signed_actual_protection_time_keeps_exact_term_members_and_charge() {
        let metrics = Arc::new(Metrics::default());
        let signer = ServiceSigner::from_seed(&[41; 32], [42; 32], metrics.clone()).unwrap();
        let members = vec![Association {
            object: [1; 32],
            length: 2048,
            digest: [2; 32],
            grant: [3; 32],
            generation: 1,
            request: [4; 32],
        }];
        let units = set_units(&members).unwrap();
        let planned = ProtectedFields {
            namespace: [5; 32],
            account: [6; 32],
            policy: [7; 32],
            original_grant: [8; 32],
            original_request: [9; 32],
            operation_grant: [8; 32],
            operation_request: [9; 32],
            previous: [0; 32],
            generation: 1,
            admitted_at: 100,
            recorded_at: 100,
            until: 990,
            charge: cost(units, 100, 990).unwrap(),
            units,
            step: 0,
            members,
        };
        let mut actual = planned.clone();
        actual.admitted_at = 102;
        actual.recorded_at = 102;
        actual.charge = cost(units, 102, 990).unwrap();
        let signed = signer.protected(actual.clone()).unwrap();
        assert!(Protected::verify(signed.bytes(), &signer.pin, &planned, &metrics).is_err());
        assert!(
            Protected::verify_request_timing(signed.bytes(), &signer.pin, &planned, 103, &metrics)
                .is_ok()
        );
        assert!(
            Protected::verify_request_timing(signed.bytes(), &signer.pin, &planned, 101, &metrics)
                .is_err()
        );
        assert!(
            Protected::verify_request_timing(signed.bytes(), &signer.pin, &planned, 990, &metrics)
                .is_err()
        );
        let mut changed = actual.clone();
        changed.until = 991;
        changed.charge = cost(units, 102, 991).unwrap();
        assert!(
            Protected::verify_request_timing(
                signer.protected(changed).unwrap().bytes(),
                &signer.pin,
                &planned,
                103,
                &metrics
            )
            .is_err()
        );
        let mut changed = actual.clone();
        changed.members[0].digest = [10; 32];
        assert!(
            Protected::verify_request_timing(
                signer.protected(changed).unwrap().bytes(),
                &signer.pin,
                &planned,
                103,
                &metrics
            )
            .is_err()
        );
        let mut changed = actual.clone();
        changed.charge = planned.charge;
        assert!(
            Protected::verify_request_timing(
                signer.protected(changed).unwrap().bytes(),
                &signer.pin,
                &planned,
                103,
                &metrics
            )
            .is_err()
        );
        let mut changed = actual;
        changed.recorded_at = 103;
        assert!(
            Protected::verify_request_timing(
                signer.protected(changed).unwrap().bytes(),
                &signer.pin,
                &planned,
                103,
                &metrics
            )
            .is_err()
        );
    }
}

#[cfg(test)]
#[path = "admission_completion_tests.rs"]
mod completion_tests;

#[cfg(test)]
mod s28_local_policy_tests {
    use super::*;
    #[test]
    fn i5_policy_uses_distinct_signed_profile_with_identical_finite_numbers() {
        let old = Policy::s28_local([1; 32], [2; 32], 100).unwrap();
        let selected = Policy::dpos_i5_local([1; 32], [2; 32], 100).unwrap();
        assert_eq!(selected.numbers(), old.numbers());
        let limits = Limits {
            objects: crate::publication::wire::S28Local::NAMESPACE_OBJECTS,
            bytes: crate::publication::wire::S28Local::NAMESPACE_BYTES,
        };
        selected.validate(limits).unwrap();
        let mut raw = Vec::new();
        selected.encode(&mut raw);
        assert_eq!(&raw[..9], b"PNDRS10F\x05");
        assert_eq!(&raw[9..41], Capacity::DposI5LocalV1.identity());
        let decoded = Policy::read(&mut Cursor::new(&raw)).unwrap();
        assert_eq!(decoded.capacity, Capacity::DposI5LocalV1);
        let mut disguised = raw;
        disguised[8] = 4;
        assert!(Policy::read(&mut Cursor::new(&disguised)).is_err());
        let mut mismatched = selected;
        mismatched.capacity = Capacity::S28LocalV1;
        assert!(mismatched.validate(limits).is_err());
    }

    #[test]
    fn seven_day_policy_is_finite_exact_and_does_not_reinterpret_old_profiles() {
        let p = Policy::s28_local([1; 32], [2; 32], 100).unwrap();
        let limits = Limits {
            objects: crate::publication::wire::S28Local::NAMESPACE_OBJECTS,
            bytes: crate::publication::wire::S28Local::NAMESPACE_BYTES,
        };
        p.validate(limits).unwrap();
        assert_eq!(p.origin().unwrap(), 100);
        assert_eq!(p.max_funded_until, 604900);
        assert_eq!(p.monetary_admission_until().unwrap(), 518500);
        let mut raw = Vec::new();
        p.encode(&mut raw);
        assert_eq!(&raw[..9], b"PNDRS10F\x04");
        let mut c = Cursor::new(&raw);
        let decoded = Policy::read(&mut c).unwrap();
        c.end().unwrap();
        decoded.validate(limits).unwrap();
        let mut widened = p.clone();
        widened.protected_members += 1;
        assert!(widened.validate(limits).is_err());
        let mut shifted = p.clone();
        shifted.max_funded_until += 1;
        assert!(shifted.validate(limits).is_err());
        assert_eq!(
            Policy::s21_laboratory([1; 32], [2; 32]).max_funded_until,
            1000
        );
        assert!(Policy::s28_local([1; 32], [2; 32], u64::MAX).is_err());
    }
}

#[cfg(test)]
mod late_completion_tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::AtomicU64;

    struct TestClock {
        now: AtomicU64,
        advance: AtomicU64,
    }
    impl Clock for TestClock {
        fn seconds(&self) -> Result<u64> {
            Ok(self
                .now
                .fetch_add(self.advance.load(Ordering::SeqCst), Ordering::SeqCst))
        }
    }
    struct Temp(std::path::PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct Fixture {
        root: std::path::PathBuf,
        store: Store,
        clock: Arc<TestClock>,
        permission: Permission,
        protect: Permission,
        bytes: Vec<u8>,
        _temp: Temp,
    }
    impl Fixture {
        fn new(completion_limit: u64) -> Result<Self> {
            let mut random = [0; 8];
            getrandom::fill(&mut random).map_err(|_| Error::StorageUnavailable)?;
            let parent = std::env::temp_dir().join(format!(
                "pndr-late-{}-{}",
                std::process::id(),
                u64::from_be_bytes(random)
            ));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&parent)
                .map_err(|_| Error::StorageUnavailable)?;
            let temp = Temp(parent.clone());
            let root = parent.join("store");
            let metrics = Arc::new(Metrics::default());
            let namespace = [11; 32];
            let grants = [1, 2]
                .into_iter()
                .map(|right| Grant {
                    capacity: Capacity::Legacy,
                    namespace,
                    id: [20 + right; 32],
                    right,
                    max_object: 65536,
                    max_bytes: 1048576,
                    max_objects: 64,
                    generation: 1,
                })
                .collect();
            let mut policy = Policy::laboratory([12; 32], [13; 32]);
            policy.completion_records = completion_limit;
            policy.protected_sets = completion_limit / 2;
            policy.protected_members = policy.protected_members.min(policy.protected_sets * 8);
            let permissions = [1, 2, 3]
                .into_iter()
                .map(|right| PermissionFields {
                    namespace,
                    grant: if right == 1 {
                        [21; 32]
                    } else {
                        [30 + right; 32]
                    },
                    account: policy.account,
                    policy: policy.id,
                    stage: [21; 32],
                    set_request: if right == 3 { [41; 32] } else { [0; 32] },
                    generation: 1,
                    right,
                })
                .collect();
            let reserved = super::super::catalog::reserved_metadata(&policy)?;
            let (provisioned, _) = Store::provision_catalog(
                &root,
                [10; 32],
                namespace,
                Limits {
                    objects: 32,
                    bytes: 32768,
                },
                grants,
                policy,
                permissions,
                super::super::catalog::DiscoverFields::new(namespace, [14; 32], [15; 32], 1, 8)?,
                reserved,
                metrics.clone(),
            )?;
            let clock = Arc::new(TestClock {
                now: AtomicU64::new(100),
                advance: AtomicU64::new(0),
            });
            let store = Store::open_with_clock(&root, metrics, clock.clone())?;
            Ok(Self {
                _temp: temp,
                root,
                store,
                clock,
                permission: provisioned.permissions[0].clone(),
                protect: provisioned.permissions[1].clone(),
                bytes: vec![99; 128],
            })
        }
        fn reserve(&self, id: u8) -> Result<Ticket> {
            let body = reserve_body(
                [id; 32],
                self.bytes.len() as u32,
                hash(&self.bytes, &self.store.metrics),
                140,
            );
            let raw = self.store.handle10(
                &Header10 {
                    op: 1,
                    permission: self.permission.clone(),
                    request: [id + 1; 32],
                    length: body.len(),
                },
                &body,
            )?;
            Ticket::parse(&raw, &self.store.pin(), &self.store.metrics)
        }
        fn ordinary_put(&self, t: &Ticket) -> Result<Vec<u8>> {
            let mut body = t.bytes().to_vec();
            body.extend_from_slice(&self.bytes);
            self.store.handle10(
                &Header10 {
                    op: 2,
                    permission: self.permission.clone(),
                    request: t.fields().request,
                    length: body.len(),
                },
                &body,
            )
        }
        fn complete(&self, t: &Ticket, until: u64) -> Result<CompletedReservation> {
            self.store
                .complete_late_reservation(&self.permission, t.bytes(), &self.bytes, until)
        }
        fn late(&self) {
            self.clock.now.store(150, Ordering::SeqCst);
        }
    }
    #[test]
    fn late_completion_signed_accounting_replay_and_protection() -> Result<()> {
        let f = Fixture::new(8)?;
        let t = f.reserve(50)?;
        let before = f.store.admission_oracle()?;
        f.late();
        assert!(matches!(f.ordinary_put(&t), Err(Error::Busy)));
        let completed = f.complete(&t, 750)?;
        let cf = completed.certificate.fields();
        assert_eq!(
            (cf.authorized_at, cf.materialized_at, cf.not_after),
            (150, 150, 750)
        );
        CompletionCertificate::verify(
            completed.certificate.bytes(),
            &f.store.pin(),
            t.bytes(),
            &completed.receipt,
            &f.store.metrics,
        )?;
        let after = f.store.admission_oracle()?;
        assert_eq!(after[0], before[0]);
        assert_eq!(after[1], 0);
        assert_eq!(after[10], 1);
        assert_eq!(after[11], f.bytes.len() as u64);
        assert_eq!(after[8], before[8]);
        assert_eq!(after[15], before[15] + 1);
        assert_eq!(f.store.test_oracle()?[0], 1);
        assert_eq!(
            f.store.required(super::super::catalog::HEAD_KEY, 40)?[..8],
            1u64.to_be_bytes()
        );
        f.clock.now.store(800, Ordering::SeqCst);
        let replay = f.complete(&t, 801)?;
        assert_eq!(replay.receipt.bytes(), completed.receipt.bytes());
        assert_eq!(replay.certificate.bytes(), completed.certificate.bytes());
        assert_eq!(f.store.admission_oracle()?, after);
        assert_eq!(f.ordinary_put(&t)?, completed.receipt.bytes());
        f.clock.now.store(151, Ordering::SeqCst);
        let body = protect_body(200, &[Association::from_receipt(&completed.receipt)])?;
        f.store.handle10(
            &Header10 {
                op: 3,
                permission: f.protect.clone(),
                request: [41; 32],
                length: body.len(),
            },
            &body,
        )?;
        f.store.audit()?;
        Ok(())
    }
    #[test]
    fn late_completion_refuses_identity_authority_bounds_and_released_hold() -> Result<()> {
        let f = Fixture::new(8)?;
        let t = f.reserve(50)?;
        f.late();
        assert!(matches!(f.complete(&t, 150), Err(Error::Denied)));
        assert!(matches!(f.complete(&t, 751), Err(Error::Denied)));
        assert!(matches!(f.complete(&t, 1001), Err(Error::Denied)));
        f.clock.now.store(995, Ordering::SeqCst);
        assert!(matches!(f.complete(&t, 1001), Err(Error::Denied)));
        f.late();
        assert!(
            f.store
                .complete_late_reservation(&f.protect, t.bytes(), &f.bytes, 200)
                .is_err()
        );
        let mut other = t.fields().clone();
        other.request = [80; 32];
        let wrong = f.store.signer.ticket(other)?;
        assert!(f.complete(&wrong, 200).is_err());
        let mut bad_bytes = f.bytes.clone();
        bad_bytes[0] ^= 1;
        assert!(
            f.store
                .complete_late_reservation(&f.permission, t.bytes(), &bad_bytes, 200)
                .is_err()
        );
        f.store.handle10(
            &Header10 {
                op: 6,
                permission: f.permission.clone(),
                request: t.fields().request,
                length: TICKET_LEN,
            },
            t.bytes(),
        )?;
        assert!(matches!(f.complete(&t, 200), Err(Error::Denied)));
        assert_eq!(f.store.admission_oracle()?[10], 0);
        let f = Fixture::new(8)?;
        let t = f.reserve(50)?;
        f.late();
        f.store.disable_grant(f.permission.fields().grant)?;
        assert!(matches!(f.complete(&t, 200), Err(Error::Denied)));
        Ok(())
    }
    #[test]
    fn late_completion_refuses_elapsed_clock_and_exhausted_shared_allowance() -> Result<()> {
        let f = Fixture::new(8)?;
        let t = f.reserve(50)?;
        f.late();
        f.clock.advance.store(50, Ordering::SeqCst);
        assert!(matches!(f.complete(&t, 200), Err(Error::Denied)));
        f.clock.advance.store(0, Ordering::SeqCst);
        assert_eq!(f.store.admission_oracle()?[10], 0);
        let f = Fixture::new(2)?;
        let tickets = [f.reserve(50)?, f.reserve(60)?, f.reserve(70)?];
        f.late();
        f.complete(&tickets[0], 200)?;
        f.complete(&tickets[1], 200)?;
        let before = f.store.admission_oracle()?;
        assert!(matches!(f.complete(&tickets[2], 200), Err(Error::Busy)));
        assert_eq!(f.store.admission_oracle()?, before);
        Ok(())
    }
    #[test]
    fn late_completion_lost_ack_reopens_one_atomic_terminal_transition() -> Result<()> {
        let mut f = Fixture::new(8)?;
        let t = f.reserve(50)?;
        f.late();
        f.store.hook = Some(Arc::new(|stage| {
            if stage == super::super::super::Stage::AfterReserveSync {
                Err(Error::PersistenceUncertain)
            } else {
                Ok(())
            }
        }));
        assert!(matches!(
            f.complete(&t, 200),
            Err(Error::PersistenceUncertain)
        ));
        let Fixture {
            _temp,
            root,
            store,
            clock,
            permission,
            bytes,
            ..
        } = f;
        drop(store);
        let store = Store::open_with_clock(&root, Arc::new(Metrics::default()), clock)?;
        let completed = store.complete_late_reservation(&permission, t.bytes(), &bytes, 200)?;
        assert_eq!(completed.certificate.fields().materialized_at, 150);
        assert_eq!(store.test_oracle()?[0], 1);
        assert_eq!(store.admission_oracle()?[10], 1);
        assert_eq!(
            store.required(super::super::catalog::HEAD_KEY, 40)?[..8],
            1u64.to_be_bytes()
        );
        store.audit()?;
        Ok(())
    }
    #[test]
    fn late_completion_audit_refuses_missing_corrupt_and_wrong_binding_certificate() -> Result<()> {
        for mode in 0..6 {
            let f = Fixture::new(8)?;
            let t = f.reserve(50)?;
            f.late();
            let complete = f.complete(&t, 200)?;
            let k = key(b'K', &[&t.fields().stage, &t.fields().request]);
            let mut batch = WriteBatch::default();
            if mode == 0 {
                batch.delete(&k);
            } else {
                let mut raw = complete.certificate.bytes().to_vec();
                if mode == 1 {
                    *raw.last_mut().unwrap() ^= 1;
                } else if mode == 4 {
                    raw = ServiceSigner::from_seed(&[77; 32], [10; 32], f.store.metrics.clone())?
                        .completion(complete.certificate.fields().clone())?
                        .bytes()
                        .to_vec();
                } else if mode == 5 {
                    raw[8] = 2;
                } else {
                    let mut fields = complete.certificate.fields().clone();
                    if mode == 2 {
                        fields.old_ticket_hash = [0; 32];
                    } else {
                        fields.receipt_hash = [0; 32];
                    }
                    raw = f.store.signer.completion(fields)?.bytes().to_vec();
                }
                batch.put(&k, raw);
            }
            f.store
                .db
                .write_opt(batch, &durability())
                .map_err(|_| Error::PersistenceUncertain)?;
            assert!(matches!(f.store.audit(), Err(Error::IntegrityFailure)));
        }
        Ok(())
    }
}
