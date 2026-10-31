//! Inactive S13 maintenance. Every authoritative row shares Store's mutex/WAL.
//! Exported records contain ciphertext and authenticated history, never keys/caps.
use super::*;
use ed25519_dalek::{Signature, VerifyingKey};
use std::collections::{BTreeMap, BTreeSet};

pub use super::publication::wire as pndr_publication;
#[path = "../../../crates/cec-core/src/pndr_directory.rs"]
pub mod pndr_directory;
#[path = "../../../crates/cec-core/src/pndr_terminal.rs"]
pub mod pndr_terminal;
#[path = "../../../crates/cec-core/src/pndr_arrangement.rs"]
pub mod wire;

pub const DISCOVERY: u8 = 1;
pub const MAINTENANCE: u8 = 2;
pub const DISCOVER: u8 = 1;
pub const RESERVE_IMPORT: u8 = 2;
pub const FREEZE: u8 = 3;
pub const EXPORT_PAGE: u8 = 4;
pub const IMPORT_OBJECT: u8 = 5;
pub const IMPORT_METADATA: u8 = 6;
pub const READY: u8 = 7;
pub const SELECT: u8 = 8;
pub const ACCEPT_SELECTION: u8 = 9;
pub const RETIREMENT_CHECK: u8 = 10;
pub const ADMISSION: u8 = 11;
pub const CAP_BODY: usize = 178;
pub const CAP_LEN: usize = CAP_BODY + 64;
pub const HEADER: usize = 9 + 1 + CAP_LEN + 32 + 4;
pub const MAX_BODY: usize = 2 * wire::MAX_PROOF_BYTES + wire::MAX_WIRE_BYTES + 16384;
pub const MAX_FRAME: usize = HEADER + MAX_BODY;
pub const LEGACY_MAX_METADATA: usize = 4 * 1024 * 1024;
pub const MAX_METADATA: usize = publication::wire::S28Local::METADATA_BYTES;
pub const MAX_ROWS: usize = 4096;
/// Local retained bookkeeping may outlive two complete wire inventories. This
/// does not change any inventory, grant, payload or metadata-byte ceiling.
pub const S28_MAX_BOOKKEEPING_ROWS: u64 = 8192;
fn bookkeeping_record_limit(capacity: publication::wire::Capacity) -> u64 {
    if capacity == publication::wire::Capacity::S28LocalV1 {
        S28_MAX_BOOKKEEPING_ROWS
    } else {
        MAX_ROWS as u64
    }
}
/// Sixteen phase rows: envelope, intent, proof binding, RESERVED intent/result,
/// frozen package/record, READY intent/result/translation, SELECTED, ACK
/// intent/result, activation proof/pointer, and one directory-floor row.
pub const ROW_PHASE_CONTROL: u64 = 16;
/// Incoming inventory bound for the finite default caller profile: retain up to
/// 256 existing rows, two times (inventory + 256 object stages + phase rows).
/// This is separate from the unchanged 4096 total-row and wire-record ceilings.
pub const FINITE_IMPORT_RECORDS: u64 = (MAX_ROWS as u64 - 256) / 2 - 256 - ROW_PHASE_CONTROL;
pub const FINITE_IMPORT_OBJECTS: u64 = 56;
pub const FINITE_IMPORT_BYTES: u64 = 2 * 1024 * 1024;
pub const FINITE_COMPLETION_OBJECTS: u64 = 8;
pub const FINITE_COMPLETION_BYTES: u64 = 512 * 1024;
/// Compatible default for the unchanged finite funded service profile. Callers
/// must still export the full inventory and refuse if it exceeds this envelope.
pub fn finite_import_maximum() -> wire::Counts {
    wire::Counts {
        objects: FINITE_IMPORT_OBJECTS,
        bytes: FINITE_IMPORT_BYTES,
        records: FINITE_IMPORT_RECORDS,
        metadata_bytes: LEGACY_MAX_METADATA as u64,
        completion_objects: FINITE_COMPLETION_OBJECTS,
        completion_bytes: FINITE_COMPLETION_BYTES,
    }
}

/// Bounded S30 adapter: complete current archives and their dependencies must
/// fit this explicit pre-loss funded promise; excess is refused, never cropped.
pub fn finite_import_maximum_for_capacity(capacity: publication::wire::Capacity) -> wire::Counts {
    if capacity != publication::wire::Capacity::S28LocalV1 {
        return finite_import_maximum();
    }
    wire::Counts {
        objects: wire::MAX_OBJECTS - FINITE_COMPLETION_OBJECTS,
        bytes: 128 * 1024 * 1024,
        // Aggregate inventory entries include OBJECTs, every retained metadata
        // row and peer receipt aliases; they are not the m-table row count.
        records: 3584,
        metadata_bytes: 64 * 1024 * 1024,
        ..finite_import_maximum()
    }
}
pub fn native_quiescent_import_maximum_for_capacity(
    capacity: publication::wire::Capacity,
) -> wire::Counts {
    if capacity != publication::wire::Capacity::S28LocalV1 {
        return native_quiescent_import_maximum();
    }
    wire::Counts {
        completion_objects: 0,
        completion_bytes: 0,
        ..finite_import_maximum_for_capacity(capacity)
    }
}
pub const fn migration_metadata_bytes(capacity: publication::wire::Capacity) -> u64 {
    match capacity {
        // I5 has no migration allocation or activation authority.
        publication::wire::Capacity::DposI5LocalV1 => 0,
        publication::wire::Capacity::S28LocalV1 => {
            publication::wire::S28Local::METADATA_BYTES as u64
        }
        _ => FINITE_METADATA_BYTES as u64,
    }
}
// Bound the next selected proof from the complete current proof and both finite
// transition tables. This reserves actual closure growth rather than allocating
// the theoretical largest publication history for every small local operation.
fn migration_control_bytes(proof: &wire::AnchorProof) -> Result<u64> {
    if proof.enrollment.capacity != publication::wire::Capacity::S28LocalV1 {
        return Ok((FINITE_METADATA_BYTES - LEGACY_MAX_METADATA) as u64);
    }
    let selected_proof =
        check(proof.encode())?.len() as u64 + 2 * wire::MAX_WIRE_BYTES as u64 + 16384;
    Ok(9 * selected_proof
        + 6 * wire::MAX_WIRE_BYTES as u64
        + 2 * (wire::MAX_TRANSLATIONS as u64 * 638 + 13)
        + MAX_ROWS as u64 * 64
        + 8 * (35 + 387))
}

/// Closed native payloads use the existing funded budget without reserving
/// future completions. FREEZE rechecks unfinished tickets under Store's mutex.
/// The byte promise is two bytes below the unchanged three-grant packing bound.
pub fn native_quiescent_import_maximum() -> wire::Counts {
    wire::Counts {
        objects: 64,
        bytes: 46 * 65536,
        completion_objects: 0,
        completion_bytes: 0,
        ..finite_import_maximum()
    }
}

/// Explicit inactive finite metadata profile: three proofs, two complete frozen
/// packages, two departing-copy packages (old and selected proofs), incoming
/// metadata, two translation tables and bounded row overhead.
/// Existing object limits remain unchanged.
pub const FINITE_METADATA_BYTES: usize = 3 * (wire::LEGACY_MAX_PROOF_BYTES + 12)
    + 2 * (wire::LEGACY_MAX_PROOF_BYTES + wire::MAX_WIRE_BYTES + 16384)
    + 2 * (2 * wire::LEGACY_MAX_PROOF_BYTES + wire::MAX_WIRE_BYTES + 16384)
    + LEGACY_MAX_METADATA
    + 2 * (1024 * 638 + 13)
    + MAX_ROWS * 64
    // At most seven signing intents per service: target RESERVED/READY/ACK
    // once, then source FROZEN/SELECTED once, plus two retiring-copy promises.
    // Original members instead source twice (four) plus two promises (six).
    // A departing own-view FROZEN replaces an outgoing source transition.
    + 8 * (35 + 387);
const MAX_PACKAGE: usize = wire::MAX_PROOF_BYTES + wire::MAX_WIRE_BYTES + 16384;
const ZERO: Id = [0; 32];
const CONFIG: &[u8] = b"m\x01\x00";
const SPENT: &[u8] = b"m\x01\x01";
pub(super) const SPENT_KEY: &[u8] = SPENT;
const ACTIVE: &[u8] = b"m\x01\x02";
fn mk(kind: u8, id: &Id) -> Vec<u8> {
    let mut key = vec![b'm', 1, kind];
    key.extend(id);
    key
}

enum FreezeStage {
    ReservationEligibility,
    PreflightInventory,
    AnticipatedEnvelope,
    ServicePreflight,
    RowPlan,
    DrainBegin,
    PendingObligation,
    Protect,
    FinalInventory,
    FinalEligibility,
    FinalEnvelope,
}
impl FreezeStage {
    #[cfg(feature = "s13-coordinator")]
    fn label(&self) -> &'static str {
        match self {
            Self::ReservationEligibility => "RESERVATION_ELIGIBILITY",
            Self::PreflightInventory => "PREFLIGHT_INVENTORY",
            Self::AnticipatedEnvelope => "ANTICIPATED_ENVELOPE",
            Self::ServicePreflight => "SERVICE_PREFLIGHT",
            Self::RowPlan => "ROW_PLAN",
            Self::DrainBegin => "DRAIN_BEGIN",
            Self::PendingObligation => "PENDING_OBLIGATION",
            Self::Protect => "PROTECT",
            Self::FinalInventory => "FINAL_INVENTORY",
            Self::FinalEligibility => "FINAL_ELIGIBILITY",
            Self::FinalEnvelope => "FINAL_ENVELOPE",
        }
    }
}
fn freeze_stage<T>(stage: FreezeStage, result: Result<T>) -> Result<T> {
    #[cfg(feature = "s13-coordinator")]
    if let Err(error) = &result {
        eprintln!(
            "S13_MIGRATION_FREEZE_{}_CLASS={}",
            stage.label(),
            *error as u8
        );
    }
    #[cfg(not(feature = "s13-coordinator"))]
    let _ = stage;
    result
}
fn freeze_envelope_failure<T>(
    stage: FreezeStage,
    limit: wire::Counts,
    used: wire::Counts,
) -> Result<T> {
    #[cfg(feature = "s13-coordinator")]
    {
        let label = stage.label();
        eprintln!(
            "S13_MIGRATION_FREEZE_{label}_OBJECTS_EXCEEDED={}",
            u8::from(used.objects > limit.objects)
        );
        eprintln!(
            "S13_MIGRATION_FREEZE_{label}_BYTES_EXCEEDED={}",
            u8::from(used.bytes > limit.bytes)
        );
        eprintln!(
            "S13_MIGRATION_FREEZE_{label}_RECORDS_EXCEEDED={}",
            u8::from(used.records > limit.records)
        );
        eprintln!(
            "S13_MIGRATION_FREEZE_{label}_METADATA_BYTES_EXCEEDED={}",
            u8::from(used.metadata_bytes > limit.metadata_bytes)
        );
        eprintln!(
            "S13_MIGRATION_FREEZE_{label}_COMPLETION_OBJECTS_EXCEEDED={}",
            u8::from(used.completion_objects > limit.completion_objects)
        );
        eprintln!(
            "S13_MIGRATION_FREEZE_{label}_COMPLETION_BYTES_EXCEEDED={}",
            u8::from(used.completion_bytes > limit.completion_bytes)
        );
    }
    #[cfg(not(feature = "s13-coordinator"))]
    let _ = (limit, used);
    freeze_stage(stage, Err(Error::Busy))
}
fn check<T>(result: wire::Result<T>) -> Result<T> {
    result.map_err(|_| Error::Denied)
}
fn blob(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    out.extend(
        u32::try_from(value.len())
            .map_err(|_| Error::Invalid)?
            .to_be_bytes(),
    );
    out.extend(value);
    Ok(())
}
pub(super) fn put_blob(out: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    blob(out, value)
}
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    fn take(&mut self, length: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(length).ok_or(Error::Invalid)?;
        let bytes = self.bytes.get(self.at..end).ok_or(Error::Invalid)?;
        self.at = end;
        Ok(bytes)
    }
    fn id(&mut self) -> Result<Id> {
        self.take(32)?.try_into().map_err(|_| Error::Invalid)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Invalid)?,
        ))
    }
    fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let length =
            u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Invalid)?) as usize;
        if length > max {
            return Err(Error::Invalid);
        }
        self.take(length)
    }
    fn end(&self) -> Result<()> {
        if self.at == self.bytes.len() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
pub(crate) fn capability_message(body: &[u8]) -> Vec<u8> {
    let mut message = b"CEC-PNDR-S13-MAINTENANCE-CAP\x01".to_vec();
    message.extend((body.len() as u32).to_be_bytes());
    message.extend(body);
    message
}
pub(crate) fn validate_capability_body(body: &[u8], pin: &Pin) -> Result<()> {
    if body.len() != CAP_BODY
        || &body[..9] != b"PNDRM13G\x01"
        || body[9..41] != *pin.network()
        || body[41..73] != *pin.service()
        || !matches!(body[169], DISCOVERY | MAINTENANCE)
        || body[137..169] == ZERO
        || body[73..105] == ZERO
        || u64::from_be_bytes(body[170..178].try_into().map_err(|_| Error::Invalid)?) == 0
    {
        return Err(Error::Denied);
    }
    Ok(())
}
#[derive(Clone)]
pub struct Capability13 {
    raw: Zeroizing<Vec<u8>>,
}
impl Capability13 {
    pub fn parse(raw: &[u8], pin: &Pin) -> Result<Self> {
        if raw.len() != CAP_LEN {
            return Err(Error::Denied);
        }
        validate_capability_body(&raw[..CAP_BODY], pin)?;
        let key = VerifyingKey::from_bytes(pin.public_key()).map_err(|_| Error::Denied)?;
        let signature =
            Signature::from_bytes(raw[CAP_BODY..].try_into().map_err(|_| Error::Denied)?);
        key.verify_strict(&capability_message(&raw[..CAP_BODY]), &signature)
            .map_err(|_| Error::Denied)?;
        Ok(Self {
            raw: Zeroizing::new(raw.to_vec()),
        })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn right(&self) -> u8 {
        self.raw[169]
    }
    pub fn enrollment(&self) -> Id {
        self.raw[73..105].try_into().expect("fixed capability")
    }
    pub fn namespace(&self) -> Id {
        self.raw[105..137].try_into().expect("fixed capability")
    }
}
pub struct MigrationCredentials {
    pub enrollment: Id,
    pub slot: u8,
    pub namespace: Id,
    pub discovery: Capability13,
    pub maintenance: Capability13,
}
impl MigrationCredentials {
    pub fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut out = Zeroizing::new(b"PNDRM13C\x01".to_vec());
        out.extend(self.enrollment);
        out.push(self.slot);
        out.extend(self.namespace);
        blob(&mut out, self.discovery.bytes())?;
        blob(&mut out, self.maintenance.bytes())?;
        Ok(out)
    }
    pub fn parse(raw: &[u8], pin: &Pin) -> Result<Self> {
        let mut reader = Reader::new(raw);
        if reader.take(9)? != b"PNDRM13C\x01" {
            return Err(Error::Invalid);
        }
        let enrollment = reader.id()?;
        let slot = reader.byte()?;
        let namespace = reader.id()?;
        let discovery = Capability13::parse(reader.blob(CAP_LEN)?, pin)?;
        let maintenance = Capability13::parse(reader.blob(CAP_LEN)?, pin)?;
        reader.end()?;
        if slot > 3
            || discovery.right() != DISCOVERY
            || maintenance.right() != MAINTENANCE
            || discovery.enrollment() != enrollment
            || maintenance.enrollment() != enrollment
            || discovery.namespace() != namespace
            || maintenance.namespace() != namespace
        {
            return Err(Error::Denied);
        }
        Ok(Self {
            enrollment,
            slot,
            namespace,
            discovery,
            maintenance,
        })
    }
}
#[derive(Clone, Copy)]
pub struct MigrationProfile {
    pub metadata_bytes: u64,
    pub metadata_records: u64,
}
impl MigrationProfile {
    pub fn for_capacity(capacity: publication::wire::Capacity) -> Self {
        Self {
            metadata_bytes: migration_metadata_bytes(capacity),
            metadata_records: MAX_ROWS as u64,
        }
    }
    fn validate(self, capacity: publication::wire::Capacity) -> Result<()> {
        if self.metadata_bytes == 0
            || self.metadata_bytes > migration_metadata_bytes(capacity)
            || self.metadata_records == 0
            || self.metadata_records > bookkeeping_record_limit(capacity)
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
}
struct Configuration {
    enrollment: wire::Enrollment,
    slot: u8,
    profile: MigrationProfile,
    credentials: MigrationCredentials,
}
impl Configuration {
    fn decode(bytes: &[u8], pin: &Pin) -> Result<Self> {
        let mut reader = Reader::new(bytes);
        if reader.take(9)? != b"PNDRM13N\x01" {
            return Err(Error::IntegrityFailure);
        }
        let enrollment = check(wire::Enrollment::parse(reader.blob(16384)?))?;
        let slot = reader.byte()?;
        let profile = MigrationProfile {
            metadata_bytes: reader.u64()?,
            metadata_records: reader.u64()?,
        };
        profile.validate(enrollment.capacity)?;
        let credentials = MigrationCredentials::parse(reader.blob(2048)?, pin)?;
        reader.end()?;
        if slot > 3
            || credentials.slot != slot
            || credentials.enrollment != check(enrollment.identity())?
            || enrollment.domains[slot as usize].key != *pin.public_key()
            || enrollment.namespaces[slot as usize] != credentials.namespace
        {
            return Err(Error::IntegrityFailure);
        }
        Ok(Self {
            enrollment,
            slot,
            profile,
            credentials,
        })
    }
}
/// Selected provider context is DATA until the owner completes a genuine FENCE.
#[derive(Clone)]
pub struct MigrationPublicationContext {
    pub arrangement: Id,
    pub arrangement_generation: u64,
    pub pair: publication::wire::Pair,
    pub domain: usize,
    pub head: Id,
    pub generation: u64,
    pub session: Id,
    pub anchor: Id,
    pub floors: [pndr_terminal::TerminalFloor; 2],
    pub ready: bool,
}
impl Store {
    pub(super) fn migration_enabled(&self) -> Result<bool> {
        Ok(self.migration_config()?.is_some())
    }
    fn migration_config(&self) -> Result<Option<Configuration>> {
        let config = self
            .read(CONFIG, 20000)?
            .map(|raw| Configuration::decode(&raw, &self.pin()))
            .transpose()?;
        if config
            .as_ref()
            .is_some_and(|c| c.enrollment.capacity != self.config.capacity)
        {
            return Err(Error::IntegrityFailure);
        }
        Ok(config)
    }
    /// Owner-local initial registration. All four domains must already exist.
    /// There is no wire enrollment or signer-key import endpoint.
    pub fn enroll_migration(
        &self,
        enrollment: &wire::Enrollment,
        slot: u8,
        profile: MigrationProfile,
    ) -> Result<MigrationCredentials> {
        profile.validate(enrollment.capacity)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            if slot > 3
                || enrollment.capacity != self.config.capacity
                || enrollment.domains[slot as usize].key != *self.pin().public_key()
                || enrollment.domains[slot as usize].enrollment
                    != self.enrollment12()?.identity(&self.metrics)
                || enrollment.namespaces[slot as usize] != self.config.namespace
                || enrollment.network != *self.pin().network()
            {
                return Err(Error::Denied);
            }
            let encoded = check(enrollment.encode())?;
            if let Some(existing) = self.migration_config()? {
                return if check(existing.enrollment.encode())? == encoded
                    && existing.slot == slot
                    && existing.profile.metadata_bytes == profile.metadata_bytes
                    && existing.profile.metadata_records == profile.metadata_records
                {
                    self.barrier()?;
                    Ok(existing.credentials)
                } else {
                    Err(Error::ImmutableConflict)
                };
            }
            let enrollment_id = check(enrollment.identity())?;
            let mut capabilities = Vec::new();
            for right in [DISCOVERY, MAINTENANCE] {
                let mut grant = [0; 32];
                getrandom::fill(&mut grant).map_err(|_| Error::StorageUnavailable)?;
                let mut body = b"PNDRM13G\x01".to_vec();
                body.extend(self.pin().network());
                body.extend(self.pin().service());
                body.extend(enrollment_id);
                body.extend(self.config.namespace);
                body.extend(grant);
                body.push(right);
                body.extend(enrollment.retention_until.to_be_bytes());
                capabilities.push(Capability13::parse(
                    &self.signer.migration_capability(&body)?,
                    &self.pin(),
                )?);
            }
            let maintenance = capabilities.pop().ok_or(Error::IntegrityFailure)?;
            let discovery = capabilities.pop().ok_or(Error::IntegrityFailure)?;
            let credentials = MigrationCredentials {
                enrollment: enrollment_id,
                slot,
                namespace: self.config.namespace,
                discovery,
                maintenance,
            };
            let mut raw = b"PNDRM13N\x01".to_vec();
            blob(&mut raw, &encoded)?;
            raw.push(slot);
            raw.extend(profile.metadata_bytes.to_be_bytes());
            raw.extend(profile.metadata_records.to_be_bytes());
            blob(&mut raw, &credentials.encode()?)?;
            let mut batch = WriteBatch::default();
            batch.put(CONFIG, &raw);
            batch.put(SPENT, 0u64.to_be_bytes());
            self.migration_write(batch)?;
            if self.required(CONFIG, 20000)? != raw {
                return Err(Error::PersistenceUncertain);
            }
            Ok(credentials)
        })())
    }
    /// Explicit owner-local resource overdelivery, never a wire capability or
    /// grant extension. The caller supplies the exact retained old profile;
    /// every subsequent reservation still needs its own funded admission.
    pub fn grow_migration_bookkeeping(
        &self,
        enrollment: &wire::Enrollment,
        expected: MigrationProfile,
        records: u64,
    ) -> Result<()> {
        if enrollment.capacity != publication::wire::Capacity::S28LocalV1 {
            return Err(Error::Denied);
        }
        expected.validate(enrollment.capacity)?;
        let enlarged = MigrationProfile {
            metadata_records: records,
            ..expected
        };
        enlarged.validate(enrollment.capacity)?;
        if records <= expected.metadata_records {
            return Err(Error::Invalid);
        }
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            if self.poisoned.load(Ordering::SeqCst) {
                return Err(Error::StorageUnavailable);
            }
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            let encoded = check(enrollment.encode())?;
            if check(config.enrollment.encode())? != encoded {
                return Err(Error::Denied);
            }
            if config.profile.metadata_bytes != expected.metadata_bytes
                || config.profile.metadata_records != expected.metadata_records
            {
                return Err(Error::ImmutableConflict);
            }
            let funded = self.required(admission::ACCOUNTING, 128)?;
            if self.migration_live_rows()?.is_some()
                || self.migration_frozen_current()?
                || self.migration_remaining_hold()? != (0, 0)
                || self.migration_pending_allocation()? != (0, 0)
                || self.migration_has_unfinished_tickets()?
                || funded[8..40].iter().any(|byte| *byte != 0)
                || self.publication_migration_binding()?.3 != ZERO
            {
                return Err(Error::Busy);
            }
            self.check_host_admission_disk()?;
            self.migration_preflight_service(0, 0, enrollment.retention_until, 0)?;
            // Preserve the exact signed enrollment, credentials and every other
            // retained byte. Only this local profile's row allowance changes.
            let mut raw = self.required(CONFIG, 20000)?;
            let at = 9 + 4 + encoded.len() + 1 + 8;
            raw.get_mut(at..at + 8)
                .ok_or(Error::IntegrityFailure)?
                .copy_from_slice(&records.to_be_bytes());
            let mut batch = WriteBatch::default();
            batch.put(CONFIG, &raw);
            self.migration_write(batch)?;
            if self.required(CONFIG, 20000)? != raw {
                return Err(Error::PersistenceUncertain);
            }
            self.audit_inner()?;
            self.barrier()
        })())
    }
    /// Local readback for explicit resource admission and uncertainty
    /// reconciliation. No barrier, signature, reservation or disk mutation.
    pub fn migration_bookkeeping_profile(
        &self,
        enrollment: &wire::Enrollment,
    ) -> Result<MigrationProfile> {
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            if self.poisoned.load(Ordering::SeqCst) {
                return Err(Error::StorageUnavailable);
            }
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            if check(config.enrollment.encode())? != check(enrollment.encode())? {
                return Err(Error::Denied);
            }
            Ok(config.profile)
        })())
    }
    /// Local administration of the existing public-directory issuer's floor.
    /// No enrollment, activation proof, grant or publication row is replaced.
    pub fn advance_migration_directory(
        &self,
        enrollment: &wire::Enrollment,
        previous: &[u8],
        fresh: &[u8],
    ) -> Result<()> {
        if enrollment.capacity != publication::wire::Capacity::S28LocalV1 {
            return Err(Error::Denied);
        }
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            if check(config.enrollment.encode())? != check(enrollment.encode())? {
                return Err(Error::Denied);
            }
            let mut trust = pndr_directory::DirectoryTrust::from_retained(
                enrollment.network,
                enrollment.directory_key,
                previous,
            )
            .map_err(|_| Error::Denied)?;
            let now = self.clock.seconds()?;
            let directory = trust.verify(fresh, now).map_err(|_| Error::Denied)?;
            check(enrollment.verify_directory(directory, now))?;
            let old_body = previous
                .get(..previous.len().checked_sub(64).ok_or(Error::Invalid)?)
                .ok_or(Error::Invalid)?;
            let fresh_body = fresh
                .get(..fresh.len().checked_sub(64).ok_or(Error::Invalid)?)
                .ok_or(Error::Invalid)?;
            let old = pndr_directory::Roster::parse(old_body).map_err(|_| Error::Denied)?;
            let new = pndr_directory::Roster::parse(fresh_body).map_err(|_| Error::Denied)?;
            let mut expected = old;
            expected.generation = expected.generation.checked_add(1).ok_or(Error::Invalid)?;
            expected.not_before = new.not_before;
            expected.expires_at = new.expires_at;
            if expected
                .encode_for_capacity(enrollment.capacity)
                .map_err(|_| Error::Denied)?
                != fresh_body
            {
                return Err(Error::Denied);
            }
            let key = mk(31, &ZERO);
            let current = self.required(&key, pndr_directory::MAX_ROSTER_BYTES)?;
            if current != previous && current != fresh {
                return Err(Error::ImmutableConflict);
            }
            if self.read(ACTIVE, 32)?.is_none()
                || self.migration_live_rows()?.is_some()
                || self.migration_frozen_current()?
                || self.migration_remaining_hold()? != (0, 0)
                || self.migration_pending_allocation()? != (0, 0)
                || self.migration_has_unfinished_tickets()?
                || self.publication_migration_binding()?.3 != ZERO
            {
                return Err(Error::Busy);
            }
            if current != fresh {
                let mut batch = WriteBatch::default();
                batch.put(&key, fresh);
                self.migration_write(batch)?;
            }
            if self.required(&key, pndr_directory::MAX_ROSTER_BYTES)? != fresh {
                return Err(Error::PersistenceUncertain);
            }
            self.audit_inner()?;
            self.barrier()
        })())
    }
    pub fn authorize13(&self, cap: &Capability13, maintenance: bool) -> Result<()> {
        let config = self.migration_config()?.ok_or(Error::Denied)?;
        Capability13::parse(cap.bytes(), &self.pin())?;
        let expected = if maintenance {
            &config.credentials.maintenance
        } else {
            &config.credentials.discovery
        };
        if expected.bytes() != cap.bytes() {
            return Err(Error::Denied);
        }
        if self.poisoned.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        Ok(())
    }
    fn migration_write(&self, batch: WriteBatch) -> Result<()> {
        self.migration_check_batch(&batch)?;
        self.db
            .write_opt(batch, &durability())
            .map_err(|_| Error::PersistenceUncertain)?;
        self.metrics.add(metric::SYNC_BATCH, 1);
        self.barrier()
    }
    pub(super) fn migration_check_batch(&self, batch: &WriteBatch) -> Result<()> {
        #[derive(Default)]
        struct Changes(BTreeMap<Vec<u8>, Option<Vec<u8>>>);
        impl rocksdb::WriteBatchIterator for Changes {
            fn put(&mut self, key: &[u8], value: &[u8]) {
                if key.starts_with(b"m\x01") {
                    self.0.insert(key.to_vec(), Some(value.to_vec()));
                }
            }
            fn delete(&mut self, key: &[u8]) {
                if key.starts_with(b"m\x01") {
                    self.0.insert(key.to_vec(), None);
                }
            }
        }
        let mut changes = Changes::default();
        batch.iterate(&mut changes);
        if changes.0.is_empty() {
            return Ok(());
        }
        let config = match changes.0.get(CONFIG).and_then(|value| value.as_ref()) {
            Some(raw) => Configuration::decode(raw, &self.pin())?,
            None => self.migration_config()?.ok_or(Error::Denied)?,
        };
        let mut lengths = BTreeMap::new();
        let mut envelopes = BTreeMap::new();
        let mut iterator = self.db.raw_iterator();
        iterator.seek(b"m\x01");
        while iterator.valid() && iterator.key().is_some_and(|key| key.starts_with(b"m\x01")) {
            if iterator
                .key()
                .is_some_and(|key| key.len() == 35 && key[2] == 46)
            {
                envelopes.insert(
                    iterator.key().ok_or(Error::IntegrityFailure)?.to_vec(),
                    RowEnvelope::parse(
                        iterator.value().ok_or(Error::IntegrityFailure)?,
                        config.profile.metadata_records,
                    )?,
                );
            }
            lengths.insert(
                iterator.key().ok_or(Error::IntegrityFailure)?.to_vec(),
                iterator.value().ok_or(Error::IntegrityFailure)?.len(),
            );
            iterator.next();
        }
        iterator.status().map_err(|_| Error::IntegrityFailure)?;
        for (key, value) in changes.0 {
            match value {
                Some(value) => {
                    if key.len() == 35 && key[2] == 46 {
                        envelopes.insert(
                            key.clone(),
                            RowEnvelope::parse(&value, config.profile.metadata_records)?,
                        );
                    }
                    lengths.insert(key, value.len());
                }
                None => {
                    envelopes.remove(&key);
                    lengths.remove(&key);
                }
            }
        }
        // An unsigned RESERVED intent already promises room for its eventual
        // signed result. Reserve that row's exact extent in every prospective
        // census, including the pre-sign/debit batch and intervening writes after
        // restart. No fabricated record or signature is stored.
        let pending_results: Vec<_> = lengths
            .keys()
            .filter(|key| key.len() == 35 && key.starts_with(b"m\x01\x2d"))
            .map(|key| {
                let mut result = key.clone();
                result[2] = 11;
                result
            })
            .collect();
        for key in pending_results {
            lengths.entry(key).or_insert(451);
        }
        let mut metadata = 0u64;
        let mut snapshots = 0u64;
        let mut staging = 0u64;
        for (key, length) in &lengths {
            let total = (key.len() + length) as u64;
            match key.get(2) {
                Some(15) => snapshots = snapshots.checked_add(total).ok_or(Error::Busy)?,
                Some(26) => staging = staging.checked_add(total).ok_or(Error::Busy)?,
                _ => metadata = metadata.checked_add(total).ok_or(Error::Busy)?,
            }
        }
        let live: Vec<_> = envelopes.values().filter(|row| !row.finished).collect();
        if live.len() > 1 {
            return Err(Error::Busy);
        }
        if let Some(row) = live.first() {
            // One live operation reserves its complete growth once. Rows it
            // has already written consume that envelope, not a second copy.
            // A later operation must reserve afresh from its actual new base.
            let actual = lengths.len() as u64;
            if actual > row.base.checked_add(row.growth).ok_or(Error::Busy)?
                || row
                    .base
                    .checked_add(row.growth)
                    .is_none_or(|n| n > config.profile.metadata_records)
            {
                return Err(Error::Busy);
            }
        }
        if lengths.len() as u64 > config.profile.metadata_records
            || metadata > config.profile.metadata_bytes
            || snapshots
                > 2 * (wire::max_data_bytes(config.enrollment.capacity)
                    + wire::max_metadata_bytes(config.enrollment.capacity))
                    + (2 * MAX_ROWS * 35) as u64
            || staging > wire::max_data_bytes(config.enrollment.capacity) + (256 * 35) as u64
        {
            return Err(Error::Busy);
        }
        Ok(())
    }
    pub(super) fn migration_spent(&self) -> Result<u64> {
        match self.read(SPENT, 8)? {
            Some(raw) => Ok(u64::from_be_bytes(
                raw.try_into().map_err(|_| Error::IntegrityFailure)?,
            )),
            None => Ok(0),
        }
    }
    pub(super) fn migration_key(&self, key: &[u8], value: &[u8]) -> bool {
        key.starts_with(b"m\x01")
            && key.len() <= 100
            && value.len() <= migration_metadata_bytes(self.config.capacity) as usize
    }
    pub(super) fn migration_check_original_write(&self) -> Result<()> {
        if self.migration_has_barrier()? {
            Err(Error::Stale)
        } else {
            Ok(())
        }
    }
    pub(super) fn migration_check_write(&self) -> Result<()> {
        if self.migration_frozen_current()? {
            Err(Error::Stale)
        } else {
            if self.migration_live_rows()?.is_some() {
                return Err(Error::Busy);
            }
            if let Some(config) = self.migration_config()? {
                if self.clock.seconds()? >= config.enrollment.retention_until {
                    return Err(Error::Busy);
                }
            }
            Ok(())
        }
    }
}

fn counts_bytes(counts: wire::Counts) -> Vec<u8> {
    [
        counts.objects,
        counts.bytes,
        counts.records,
        counts.metadata_bytes,
        counts.completion_objects,
        counts.completion_bytes,
    ]
    .into_iter()
    .flat_map(u64::to_be_bytes)
    .collect()
}
fn read_counts(
    reader: &mut Reader<'_>,
    capacity: publication::wire::Capacity,
) -> Result<wire::Counts> {
    let counts = wire::Counts {
        objects: reader.u64()?,
        bytes: reader.u64()?,
        records: reader.u64()?,
        metadata_bytes: reader.u64()?,
        completion_objects: reader.u64()?,
        completion_bytes: reader.u64()?,
    };
    check(counts.validate_for_capacity(capacity))?;
    Ok(counts)
}
fn record_fields(
    intent: &wire::MigrationIntent,
    kind: u8,
    actor: u8,
    inventory: Id,
    counts: wire::Counts,
) -> Result<wire::RecordFields> {
    Ok(wire::RecordFields {
        kind,
        actor,
        enrollment: intent.enrollment,
        intent: check(intent.identity())?,
        old: check(intent.old.identity())?,
        new: check(intent.new.identity())?,
        inventory,
        mappings: ZERO,
        reservation: ZERO,
        freeze: ZERO,
        ready: ZERO,
        selection: ZERO,
        retention_until: intent.retention_until,
        counts,
    })
}
fn object_key(intent: &Id, item: &Id) -> Id {
    let mut value = b"PNDR-S13-IMMUTABLE-ITEM\x01".to_vec();
    value.extend(intent);
    value.extend(item);
    wire::digest(&value)
}
pub(super) fn copy_request(intent: &Id, object: &Id) -> Id {
    let mut value = b"PNDR-S13-COPY-REQUEST\x01".to_vec();
    value.extend(intent);
    value.extend(object);
    wire::digest(&value)
}
impl Store {
    /// Match an existing atomic copy mapping for the allocator's bounded hint.
    /// This is not proof that an ordinary caller could not choose the same
    /// request identity; allocation must still preserve earlier usable capacity.
    pub(super) fn migration_has_copy_mapping(
        &self,
        intent: &Id,
        receipt: &Receipt,
    ) -> Result<bool> {
        let object = receipt.fields().object;
        let mut found = false;
        for kind in [17, 41] {
            if let Some(raw) = self.read(&mk(kind, &object_key(intent, &object)), 1024)? {
                let mut reader = Reader::new(&raw);
                let saved_intent = reader.id()?;
                let source = reader.blob(318)?;
                let destination = reader.blob(318)?;
                reader.end()?;
                if saved_intent != *intent || source.len() != 318 || destination != receipt.bytes()
                {
                    return Err(Error::IntegrityFailure);
                }
                found = true;
            }
        }
        Ok(found)
    }
}
/// Complete immutable frozen manifest, with original signed records untouched.
#[derive(Clone)]
pub struct FrozenPackage {
    pub intent: wire::MigrationIntent,
    pub inventory: wire::Inventory,
    pub reservation: wire::Record,
    pub freeze: wire::Record,
    pub anchor_proof: wire::AnchorProof,
}
impl FrozenPackage {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = b"PNDRM13F\x01".to_vec();
        for raw in [
            check(self.intent.encode())?,
            check(
                self.inventory
                    .encode_for_capacity(self.anchor_proof.enrollment.capacity),
            )?,
            self.reservation.bytes().to_vec(),
            self.freeze.bytes().to_vec(),
            check(self.anchor_proof.encode())?,
        ] {
            blob(&mut out, &raw)?;
        }
        Ok(out)
    }
    pub fn parse(raw: &[u8], enrollment: &wire::Enrollment) -> Result<Self> {
        let mut reader = Reader::new(raw);
        if reader.take(9)? != b"PNDRM13F\x01" {
            return Err(Error::Invalid);
        }
        let intent = check(wire::MigrationIntent::parse(reader.blob(4096)?))?;
        let inventory = check(wire::Inventory::parse_for_capacity(
            reader.blob(wire::MAX_WIRE_BYTES)?,
            enrollment.capacity,
        ))?;
        let reservation = check(wire::Record::parse(reader.blob(512)?, enrollment))?;
        let freeze = check(wire::Record::parse(reader.blob(512)?, enrollment))?;
        let anchor_proof = check(wire::AnchorProof::parse(
            reader.blob(wire::MAX_PROOF_BYTES)?,
        ))?;
        reader.end()?;
        let package = Self {
            intent,
            inventory,
            reservation,
            freeze,
            anchor_proof,
        };
        package.validate(enrollment)?;
        Ok(package)
    }
    fn validate(&self, enrollment: &wire::Enrollment) -> Result<()> {
        check(self.intent.verify(enrollment))?;
        check(self.inventory.verify(enrollment))?;
        let r = self.reservation.fields();
        let f = self.freeze.fields();
        if r.kind != wire::RESERVED
            || r.actor != self.intent.target
            || r.intent != check(self.intent.identity())?
            || r.old != check(self.intent.old.identity())?
            || r.new != check(self.intent.new.identity())?
            || r.inventory != ZERO
            || r.mappings != ZERO
            || r.reservation != ZERO
            || r.freeze != ZERO
            || r.ready != ZERO
            || r.selection != ZERO
            || f.kind != wire::FROZEN
            || f.actor != self.intent.survivor
            || f.intent != r.intent
            || f.old != r.old
            || f.new != r.new
            || f.reservation != self.reservation.identity()
            || f.inventory != check(self.inventory.commitment_for_capacity(enrollment.capacity))?
            || f.counts != check(self.inventory.counts_for_capacity(enrollment.capacity))?
            || !r.counts.covers(f.counts)
            || self.inventory.source != self.intent.survivor
            || r.retention_until < self.intent.retention_until
            || f.retention_until != self.intent.retention_until
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}
fn presign_fields(raw: &[u8], capacity: publication::wire::Capacity) -> Result<wire::RecordFields> {
    let mut r = Reader::new(raw);
    if r.take(9)? != b"PNDRS13R\x01" {
        return Err(Error::IntegrityFailure);
    }
    let fields = wire::RecordFields {
        kind: r.byte()?,
        actor: r.byte()?,
        enrollment: r.id()?,
        intent: r.id()?,
        old: r.id()?,
        new: r.id()?,
        inventory: r.id()?,
        mappings: r.id()?,
        reservation: r.id()?,
        freeze: r.id()?,
        ready: r.id()?,
        selection: r.id()?,
        retention_until: r.u64()?,
        counts: read_counts(&mut r, capacity)?,
    };
    r.end()?;
    if check(fields.body_for_capacity(capacity))? != raw {
        return Err(Error::IntegrityFailure);
    }
    Ok(fields)
}
#[derive(Clone, Copy)]
struct RowEnvelope {
    mode: u8,
    finished: bool,
    base: u64,
    growth: u64,
}
impl RowEnvelope {
    fn encode(self) -> Vec<u8> {
        let mut out = vec![self.mode, u8::from(self.finished)];
        out.extend(self.base.to_be_bytes());
        out.extend(self.growth.to_be_bytes());
        out
    }
    fn parse(raw: &[u8], maximum: u64) -> Result<Self> {
        let mut r = Reader::new(raw);
        let mode = r.byte()?;
        let done = r.byte()?;
        let base = r.u64()?;
        let growth = r.u64()?;
        r.end()?;
        if !(1..=4).contains(&mode) || done > 1 || growth == 0 || growth > maximum || base > maximum
        {
            return Err(Error::IntegrityFailure);
        }
        Ok(Self {
            mode,
            finished: done == 1,
            base,
            growth,
        })
    }
}
impl Store {
    fn migration_live_rows(&self) -> Result<Option<(Id, RowEnvelope)>> {
        let Some(config) = self.migration_config()? else {
            return Ok(None);
        };
        let maximum = config.profile.metadata_records;
        let mut found = None;
        let mut it = self.db.raw_iterator();
        it.seek(b"m\x01\x2e");
        while it.valid() && it.key().is_some_and(|k| k.starts_with(b"m\x01\x2e")) {
            let row = RowEnvelope::parse(it.value().ok_or(Error::IntegrityFailure)?, maximum)?;
            if !row.finished {
                if found.is_some() {
                    return Err(Error::IntegrityFailure);
                }
                found = Some((
                    it.key().ok_or(Error::IntegrityFailure)?[3..]
                        .try_into()
                        .map_err(|_| Error::IntegrityFailure)?,
                    row,
                ));
            }
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        Ok(found)
    }
    fn migration_row_plan(&self, scope: Id, mode: u8, growth: u64) -> Result<RowEnvelope> {
        let config = self.migration_config()?.ok_or(Error::Denied)?;
        // Smaller profiles may enroll/discover, but cannot promise the complete
        // finite proof/package/import/retirement closure and future byte growth.
        if config.profile.metadata_bytes != migration_metadata_bytes(config.enrollment.capacity) {
            return Err(Error::Busy);
        }

        if let Some((id, row)) = self.migration_live_rows()? {
            if id != scope || row.mode != mode {
                return Err(Error::Busy);
            }
            return Ok(row);
        }
        if let Some(raw) = self.read(&mk(46, &scope), 18)? {
            let row = RowEnvelope::parse(&raw, config.profile.metadata_records)?;
            if row.mode != mode {
                return Err(Error::ImmutableConflict);
            }
            return Ok(row);
        }
        let mut base = 0;
        let mut it = self.db.raw_iterator();
        it.seek(b"m\x01");
        while it.valid() && it.key().is_some_and(|k| k.starts_with(b"m\x01")) {
            base += 1;
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        if growth == 0 || growth > config.profile.metadata_records {
            return Err(Error::Busy);
        }
        let row = RowEnvelope {
            mode,
            finished: false,
            base,
            growth,
        };
        RowEnvelope::parse(&row.encode(), config.profile.metadata_records)?;
        Ok(row)
    }
    fn migration_finish_rows(&self, batch: &mut WriteBatch, scope: Id, mode: u8) -> Result<()> {
        if let Some(raw) = self.read(&mk(46, &scope), 18)? {
            let maximum = self
                .migration_config()?
                .ok_or(Error::Denied)?
                .profile
                .metadata_records;
            let mut row = RowEnvelope::parse(&raw, maximum)?;
            if row.mode != mode {
                return Err(Error::ImmutableConflict);
            }
            row.finished = true;
            batch.put(mk(46, &scope), row.encode());
        }
        Ok(())
    }
    fn migration_finish_activation_rows(
        &self,
        batch: &mut WriteBatch,
        arrangement: Id,
    ) -> Result<()> {
        if let Some((scope, row)) = self.migration_live_rows()? {
            if !matches!(row.mode, 1 | 2)
                || check(self.migration_intent(&scope)?.new.identity())? != arrangement
            {
                return Err(Error::Busy);
            }
            self.migration_finish_rows(batch, scope, row.mode)?;
        }
        Ok(())
    }
    fn migration_sign_target(
        &self,
        operation: u8,
        scope: Id,
        fields: wire::RecordFields,
        config: &Configuration,
    ) -> Result<wire::Record> {
        let mut key_body = vec![operation];
        key_body.extend(scope);
        let key = mk(44, &wire::digest(&key_body));
        let body = check(fields.body_for_capacity(config.enrollment.capacity))?;
        if let Some(saved) = self.read(&key, 387)? {
            if saved != body {
                return Err(Error::ImmutableConflict);
            }
            self.barrier()?;
        } else {
            let mut batch = WriteBatch::default();
            batch.put(key, &body);
            self.migration_write(batch)?;
        }
        if matches!(operation, FREEZE | DRAIN) {
            self.migration_pause(7, scope)?;
        }
        self.signer.migration_record(fields, &config.enrollment)
    }
    fn migration_anchor(
        &self,
        proof: &wire::AnchorProof,
        config: &Configuration,
    ) -> Result<wire::NativeAnchor> {
        self.migration_anchor_at(proof, config, self.clock.seconds()?)
    }
    fn migration_anchor_at(
        &self,
        proof: &wire::AnchorProof,
        config: &Configuration,
        time: u64,
    ) -> Result<wire::NativeAnchor> {
        let mut trust = pndr_directory::DirectoryTrust::new(
            config.enrollment.network,
            config.enrollment.directory_key,
        )
        .map_err(|_| Error::Denied)?;
        // Persisted directory generations are independent of arrangement generations.
        if let Some(raw) = self.read(&mk(31, &ZERO), pndr_directory::MAX_ROSTER_BYTES)? {
            trust = pndr_directory::DirectoryTrust::from_retained(
                config.enrollment.network,
                config.enrollment.directory_key,
                &raw,
            )
            .map_err(|_| Error::IntegrityFailure)?;
        }
        let anchor = check(proof.verify(&config.enrollment, &mut trust, time))?;
        if let Some(floor) = trust.retained_bytes() {
            if self
                .read(&mk(31, &ZERO), pndr_directory::MAX_ROSTER_BYTES)?
                .as_deref()
                != Some(floor)
            {
                let mut batch = WriteBatch::default();
                batch.put(mk(31, &ZERO), floor);
                self.migration_write(batch)?;
            }
        }
        Ok(anchor)
    }
    // Authentication of retained historical DATA only. This fresh trust object
    // cannot lower the durable directory floor and is never used for eligibility
    // or currentness; the selected proof is checked separately against that floor.
    fn migration_historical_anchor(
        &self,
        proof: &wire::AnchorProof,
        config: &Configuration,
    ) -> Result<wire::NativeAnchor> {
        let body = proof
            .directory
            .get(..proof.directory.len().checked_sub(64).ok_or(Error::Denied)?)
            .ok_or(Error::Denied)?;
        let roster = pndr_directory::Roster::parse(body).map_err(|_| Error::Denied)?;
        let mut trust = pndr_directory::DirectoryTrust::new(
            config.enrollment.network,
            config.enrollment.directory_key,
        )
        .map_err(|_| Error::Denied)?;
        let historical_time = roster
            .expires_at
            .saturating_sub(1)
            .min(config.enrollment.retention_until.saturating_sub(1))
            .max(roster.not_before);
        check(proof.verify(&config.enrollment, &mut trust, historical_time))
    }
    fn migration_has_barrier(&self) -> Result<bool> {
        let mut iterator = self.db.raw_iterator();
        iterator.seek(b"m\x01\x0e");
        let found = iterator.valid()
            && iterator
                .key()
                .is_some_and(|key| key.starts_with(b"m\x01\x0e"));
        iterator.status().map_err(|_| Error::StorageUnavailable)?;
        let mut drains = self.db.raw_iterator();
        drains.seek(b"m\x01\x24");
        let drained = drains.valid()
            && drains
                .key()
                .is_some_and(|key| key.starts_with(b"m\x01\x24"));
        drains.status().map_err(|_| Error::IntegrityFailure)?;
        Ok(found
            || drained
            || self.read(ACTIVE, 32)?.is_some()
            || self.migration_live_rows()?.is_some())
    }
    fn migration_frozen_current(&self) -> Result<bool> {
        let Some(config) = self.migration_config()? else {
            return Ok(false);
        };
        let arrangement = match self.read(ACTIVE, 32)? {
            Some(raw) => raw.try_into().map_err(|_| Error::IntegrityFailure)?,
            None => check(check(wire::Arrangement::genesis(&config.enrollment))?.identity())?,
        };
        Ok(self.read(&mk(14, &arrangement), 32)?.is_some()
            || self.read(&mk(36, &arrangement), 32)?.is_some())
    }
    pub(super) fn migration_publication_context(
        &self,
    ) -> Result<Option<MigrationPublicationContext>> {
        let Some(raw) = self.read(ACTIVE, 32)? else {
            return Ok(None);
        };
        let arrangement = raw.try_into().map_err(|_| Error::IntegrityFailure)?;
        self.migration_publication_context_for(arrangement)
            .map(Some)
    }
    pub(super) fn migration_publication_context_for(
        &self,
        arrangement: Id,
    ) -> Result<MigrationPublicationContext> {
        let config = self.migration_config()?.ok_or(Error::Denied)?;
        let raw = self.required(&mk(32, &arrangement), wire::MAX_PROOF_BYTES + 12)?;
        let mut reader = Reader::new(&raw);
        let time = reader.u64()?;
        let proof = check(wire::AnchorProof::parse(
            reader.blob(wire::MAX_PROOF_BYTES)?,
        ))?;
        reader.end()?;
        let mut trust = pndr_directory::DirectoryTrust::new(
            config.enrollment.network,
            config.enrollment.directory_key,
        )
        .map_err(|_| Error::Denied)?;
        let anchor = check(proof.verify(&config.enrollment, &mut trust, time))?;
        check(anchor.activation_state())?;
        if anchor.arrangement_identity() != arrangement {
            return Err(Error::IntegrityFailure);
        }
        let pair = anchor.pair().clone();
        let domain = pair
            .domains
            .iter()
            .position(|d| d.service == *self.pin().service())
            .ok_or(Error::Denied)?;
        Ok(MigrationPublicationContext {
            arrangement,
            arrangement_generation: anchor.arrangement_generation(),
            pair,
            domain,
            head: anchor.native_head(),
            generation: anchor.writer_generation(),
            session: anchor.session(),
            anchor: anchor.publication(),
            floors: anchor.floors(),
            ready: !self.migration_frozen_current_without_anchor(arrangement)?
                && self.clock.seconds()? < config.enrollment.retention_until,
        })
    }
    fn migration_frozen_current_without_anchor(&self, arrangement: Id) -> Result<bool> {
        Ok(self.read(&mk(14, &arrangement), 32)?.is_some()
            || self.read(&mk(36, &arrangement), 32)?.is_some())
    }
    fn migration_intent(&self, intent: &Id) -> Result<wire::MigrationIntent> {
        check(wire::MigrationIntent::parse(
            &self.required(&mk(10, intent), 4096)?,
        ))
    }
    fn migration_record(
        &self,
        kind: u8,
        intent: &Id,
        config: &Configuration,
    ) -> Result<wire::Record> {
        check(wire::Record::parse(
            &self.required(&mk(kind, intent), 512)?,
            &config.enrollment,
        ))
    }
    fn migration_package(&self, intent: &Id, config: &Configuration) -> Result<FrozenPackage> {
        let raw = self.read(&mk(16, intent), MAX_PACKAGE)?.ok_or_else(|| {
            if self.read(&mk(12, intent), 512).ok().flatten().is_some() {
                Error::IntegrityFailure
            } else {
                Error::Busy
            }
        })?;
        FrozenPackage::parse(&raw, &config.enrollment)
    }
    pub fn migration_reserve(
        &self,
        cap: &Capability13,
        intent: &wire::MigrationIntent,
        maximum: wire::Counts,
        proof: &wire::AnchorProof,
    ) -> Result<wire::Record> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            self.authorize13(cap, true)?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            check(intent.verify(&config.enrollment))?;
            check(maximum.validate_for_capacity(self.config.capacity))?;
            let id = check(intent.identity())?;
            let proof_id = wire::digest(&check(proof.encode())?);
            if let Some(raw) = self.read(&mk(11, &id), 512)? {
                let saved = check(wire::Record::parse(&raw, &config.enrollment))?;
                if saved.fields().counts != maximum
                    || self.read(&mk(42, &id), 32)?.as_deref() != Some(proof_id.as_slice())
                {
                    return Err(Error::ImmutableConflict);
                }
                self.barrier()?;
                return Ok(saved);
            }
            if config.enrollment.initial_slots.contains(&config.slot)
                || self.read(ACTIVE, 32)?.is_some()
            {
                return Err(Error::Denied);
            }
            let fields = record_fields(intent, wire::RESERVED, config.slot, ZERO, maximum)?;
            let body = check(fields.body_for_capacity(config.enrollment.capacity))?;
            let pending = self.read(&mk(45, &id), 387)?;
            if pending.is_none() {
                self.check_host_admission_disk()?;
            }
            if let Some(saved) = &pending {
                if saved != &body
                    || self.read(&mk(42, &id), 32)?.as_deref() != Some(proof_id.as_slice())
                {
                    return Err(Error::ImmutableConflict);
                }
            }
            let anchor = self.migration_anchor(proof, &config)?;
            self.migration_eligible(intent, maximum, proof)?;
            if anchor.arrangement_identity() != check(intent.old.identity())?
                || intent.target != config.slot
                || maximum.metadata_bytes > config.profile.metadata_bytes
                || maximum.records > config.profile.metadata_records
            {
                return Err(Error::Denied);
            }
            let control_bound = maximum
                .metadata_bytes
                .checked_add(migration_control_bytes(proof)?)
                .ok_or(Error::Invalid)?;
            if control_bound > config.profile.metadata_bytes {
                return Err(Error::Busy);
            }
            let now = self.clock.seconds()?;
            if now >= intent.retention_until
                || intent.retention_until > self.fc()?.policy.max_funded_until
            {
                return Err(Error::Busy);
            }
            let used = self.counts(T)?;
            let pending_allocation = self.migration_pending_allocation()?;
            let mut holds = self.migration_remaining_hold()?;
            if pending.is_some() {
                holds.0 = holds
                    .0
                    .checked_sub(maximum.objects + maximum.completion_objects)
                    .ok_or(Error::IntegrityFailure)?;
                holds.1 = holds
                    .1
                    .checked_sub(maximum.bytes + maximum.completion_bytes)
                    .ok_or(Error::IntegrityFailure)?;
            }
            if u64::from(used.objects)
                .checked_add(holds.0)
                .and_then(|n| n.checked_add(pending_allocation.0))
                .and_then(|n| n.checked_add(maximum.objects))
                .and_then(|n| n.checked_add(maximum.completion_objects))
                .is_none_or(|n| n > self.config.limits.objects as u64)
                || used
                    .bytes
                    .checked_add(holds.1)
                    .and_then(|n| n.checked_add(pending_allocation.1))
                    .and_then(|n| n.checked_add(maximum.bytes))
                    .and_then(|n| n.checked_add(maximum.completion_bytes))
                    .is_none_or(|n| n > self.config.limits.bytes)
            {
                return Err(Error::Busy);
            }
            let charge = admission::cost(
                1u64.checked_add(control_bound.div_ceil(1024))
                    .and_then(|n| n.checked_add(maximum.completion_objects))
                    .and_then(|n| n.checked_add(maximum.completion_bytes.div_ceil(1024)))
                    .ok_or(Error::Invalid)?,
                now,
                intent.retention_until,
            )?;
            self.migration_preflight_service(
                maximum
                    .objects
                    .checked_add(maximum.completion_objects)
                    .ok_or(Error::Busy)?,
                maximum
                    .bytes
                    .checked_add(maximum.completion_bytes)
                    .ok_or(Error::Busy)?,
                intent.retention_until,
                if pending.is_none() { charge } else { 0 },
            )?;
            let growth = maximum
                .records
                .checked_add(maximum.objects)
                .and_then(|n| n.checked_add(maximum.completion_objects))
                .and_then(|n| n.checked_add(ROW_PHASE_CONTROL))
                .ok_or(Error::Busy)?;
            let row_plan = self.migration_row_plan(id, 1, growth)?;
            if pending.is_none() {
                let mut batch = WriteBatch::default();
                batch.put(mk(46, &id), row_plan.encode());
                batch.put(mk(10, &id), check(intent.encode())?);
                batch.put(mk(42, &id), proof_id);
                batch.put(mk(45, &id), &body);
                self.migration_charge(&mut batch, charge)?;
                self.migration_write(batch)?;
            } else {
                self.barrier()?;
            }
            self.migration_pause(6, id)?;
            let record = self.signer.migration_record(fields, &config.enrollment)?;
            let mut batch = WriteBatch::default();
            batch.put(mk(11, &id), record.bytes());
            self.migration_write(batch)?;
            self.audit_inner()?;
            self.migration_record(11, &id, &config)
        })())
    }
    pub(super) fn migration_remaining_hold(&self) -> Result<(u64, u64)> {
        let Some(config) = self.migration_config()? else {
            return Ok((0, 0));
        };
        let mut total = (0u64, 0u64);
        let mut iterator = self.db.raw_iterator();
        iterator.seek(b"m\x01\x0b");
        while iterator.valid()
            && iterator
                .key()
                .is_some_and(|key| key.starts_with(b"m\x01\x0b"))
        {
            let record = check(wire::Record::parse(
                iterator.value().ok_or(Error::IntegrityFailure)?,
                &config.enrollment,
            ))?;
            let id = record.fields().intent;
            if self.read(&mk(20, &id), 512)?.is_some() {
                let package = self.migration_package(&id, &config)?;
                let counts = check(package.inventory.counts_for_capacity(self.config.capacity))?;
                total.0 = total
                    .0
                    .checked_add(counts.completion_objects)
                    .ok_or(Error::IntegrityFailure)?;
                total.1 = total
                    .1
                    .checked_add(counts.completion_bytes)
                    .ok_or(Error::IntegrityFailure)?;
            } else {
                let imported = self.migration_imported_counts(&id)?;
                let counts = record.fields().counts;
                total.0 = total
                    .0
                    .checked_add(
                        counts
                            .objects
                            .checked_add(counts.completion_objects)
                            .and_then(|n| n.checked_sub(imported.0))
                            .ok_or(Error::IntegrityFailure)?,
                    )
                    .ok_or(Error::IntegrityFailure)?;
                total.1 = total
                    .1
                    .checked_add(
                        counts
                            .bytes
                            .checked_add(counts.completion_bytes)
                            .and_then(|n| n.checked_sub(imported.1))
                            .ok_or(Error::IntegrityFailure)?,
                    )
                    .ok_or(Error::IntegrityFailure)?;
            }
            iterator.next();
        }
        iterator.status().map_err(|_| Error::IntegrityFailure)?;
        let mut pending = self.db.raw_iterator();
        pending.seek(b"m\x01\x2d");
        while pending.valid()
            && pending
                .key()
                .is_some_and(|key| key.starts_with(b"m\x01\x2d"))
        {
            let fields = presign_fields(
                pending.value().ok_or(Error::IntegrityFailure)?,
                self.config.capacity,
            )?;
            if self.read(&mk(11, &fields.intent), 512)?.is_none() {
                total.0 = total
                    .0
                    .checked_add(fields.counts.objects + fields.counts.completion_objects)
                    .ok_or(Error::IntegrityFailure)?;
                total.1 = total
                    .1
                    .checked_add(fields.counts.bytes + fields.counts.completion_bytes)
                    .ok_or(Error::IntegrityFailure)?;
            }
            pending.next();
        }
        pending.status().map_err(|_| Error::IntegrityFailure)?;
        let retirement = self.migration_retirement_hold()?;
        total.0 = total
            .0
            .checked_add(retirement.0)
            .ok_or(Error::IntegrityFailure)?;
        total.1 = total
            .1
            .checked_add(retirement.1)
            .ok_or(Error::IntegrityFailure)?;
        Ok(total)
    }
    fn migration_imported_counts(&self, intent: &Id) -> Result<(u64, u64)> {
        let Some(config) = self.migration_config()? else {
            return Ok((0, 0));
        };
        let mut total = (0u64, 0u64);
        let mut iterator = self.db.raw_iterator();
        iterator.seek(b"m\x01\x11");
        while iterator.valid()
            && iterator
                .key()
                .is_some_and(|key| key.starts_with(b"m\x01\x11"))
        {
            let mut reader = Reader::new(iterator.value().ok_or(Error::IntegrityFailure)?);
            if reader.id()? == *intent {
                let source = reader.blob(318)?;
                let target = reader.blob(318)?;
                reader.end()?;
                let receipt = Receipt::verify(
                    target,
                    &self.pin(),
                    &self.config.namespace,
                    &target[170..202]
                        .try_into()
                        .map_err(|_| Error::IntegrityFailure)?,
                    &self.metrics,
                )?;
                total.0 += 1;
                total.1 = total
                    .1
                    .checked_add(u64::from(receipt.fields().length))
                    .ok_or(Error::IntegrityFailure)?;
                let pin = Pin::new(
                    config.enrollment.network,
                    config.enrollment.domains[self.migration_intent(intent)?.survivor as usize].key,
                    &self.metrics,
                )?;
                Receipt::verify(
                    source,
                    &pin,
                    &source[74..106]
                        .try_into()
                        .map_err(|_| Error::IntegrityFailure)?,
                    &receipt.fields().object,
                    &self.metrics,
                )?;
            }
            iterator.next();
        }
        iterator.status().map_err(|_| Error::IntegrityFailure)?;
        Ok(total)
    }
}

impl Store {
    fn migration_inventory(
        &self,
        config: &Configuration,
        anchor: &wire::NativeAnchor,
        cut: (&wire::MigrationIntent, u8),
    ) -> Result<(wire::Inventory, Vec<(Id, Vec<u8>)>)> {
        self.migration_inventory_view(config, anchor, cut, &BTreeSet::new(), &BTreeMap::new())
    }
    /// Exact, caller-validated bookkeeping exclusions and value normalization
    /// apply during the census, before unchanged inventory bounds are checked.
    fn migration_inventory_view(
        &self,
        config: &Configuration,
        anchor: &wire::NativeAnchor,
        cut: (&wire::MigrationIntent, u8),
        excluded: &BTreeSet<Vec<u8>>,
        normalized: &BTreeMap<Vec<u8>, Vec<u8>>,
    ) -> Result<(wire::Inventory, Vec<(Id, Vec<u8>)>)> {
        // This view precedes its own immutable FROZEN signing intent and final
        // package. Retain that exact intent locally, but do not let a restart
        // include it in the very inventory it already commits. Later cuts
        // include this row normally; no historical signing intent is discarded.
        let cut_id = check(cut.0.identity())?;
        let mut phase = vec![cut.1];
        phase.extend(cut_id);
        let own_presign = mk(44, &wire::digest(&phase));
        let mut items = Vec::new();
        let mut payloads = Vec::new();
        let mut historical = BTreeSet::new();
        let mut iterator = self.db.raw_iterator();
        iterator.seek_to_first();
        while iterator.valid() {
            let key = iterator.key().ok_or(Error::IntegrityFailure)?;
            let stored = iterator.value().ok_or(Error::IntegrityFailure)?;
            if excluded.contains(key) {
                iterator.next();
                continue;
            }
            let value = normalized.get(key).map(Vec::as_slice).unwrap_or(stored);
            if key == own_presign {
                let fields = presign_fields(value, self.config.capacity)?;
                if fields.kind != wire::FROZEN
                    || fields.actor != config.slot
                    || fields.enrollment != check(config.enrollment.identity())?
                    || fields.intent != cut_id
                    || fields.old != check(cut.0.old.identity())?
                    || fields.new != check(cut.0.new.identity())?
                    || fields.retention_until != cut.0.retention_until
                {
                    return Err(Error::IntegrityFailure);
                }
                iterator.next();
                continue;
            }
            if key[0] == b'O' {
                let object: Id = key[34..66]
                    .try_into()
                    .map_err(|_| Error::IntegrityFailure)?;
                let (receipt, bytes) = self.association(&object)?;
                historical.insert(receipt.bytes().to_vec());
                items.push(wire::Entry {
                    kind: wire::OBJECT,
                    key: object,
                    digest: receipt.fields().digest,
                    length: bytes.len() as u64,
                    association: receipt.bytes().to_vec(),
                    completion_objects: 0,
                    completion_bytes: 0,
                });
                payloads.push((object_key(&[wire::OBJECT; 32], &object), bytes));
            } else if key != N && key != journal::REGISTRY && key != CONFIG && key[0] != b'r' {
                // m17 translations retain genuine source receipts through later
                // migrations; they never carry bearer capabilities.
                if key.starts_with(b"m\x01\x23") {
                    historical.insert(value.to_vec());
                }
                if key.starts_with(b"m\x01\x11") {
                    let mut reader = Reader::new(value);
                    reader.id()?;
                    historical.insert(reader.blob(318)?.to_vec());
                    historical.insert(reader.blob(318)?.to_vec());
                    reader.end()?;
                }
                let kind = match key[0] {
                    b'C' | b'H' => wire::CATALOG,
                    b'P' | b'E' | b'M' => wire::PROTECTION,
                    b'V' => wire::PENDING,
                    b'e' | b'j' => wire::MANIFEST,
                    b'x' | b'y' | b't' | b'i' | b'v' | b'w' | b'h' => wire::PUBLICATION,
                    b'g' => {
                        iterator.next();
                        continue;
                    } // writer bearer registry
                    b'm' => wire::MIGRATION,
                    // Audited counters, immutable payload associations and spent
                    // funding totals contain no capability signature or key seed.
                    b'I' | b'R' | b'Q' | b'U' | b'L' | b'T' | b'A' | b'D' | b'Z' | b'K' => {
                        wire::CONTROL
                    }
                    _ => return Err(Error::IntegrityFailure),
                };
                let mut payload = Vec::new();
                blob(&mut payload, key)?;
                blob(&mut payload, value)?;
                let id = wire::digest(key);
                let pending = kind == wire::PENDING
                    && value.len() == admission::TICKET_LEN + 16
                    && value[admission::TICKET_LEN..] == [0; 16];
                let completion_bytes = if pending {
                    u32::from_be_bytes(
                        value[306..310]
                            .try_into()
                            .map_err(|_| Error::IntegrityFailure)?,
                    ) as u64
                } else {
                    0
                };
                items.push(wire::Entry {
                    kind,
                    key: id,
                    digest: hash(&payload, &self.metrics),
                    length: payload.len() as u64,
                    association: Vec::new(),
                    completion_objects: u64::from(pending),
                    completion_bytes,
                });
                payloads.push((object_key(&[kind; 32], &id), payload));
            }
            iterator.next();
        }
        iterator.status().map_err(|_| Error::IntegrityFailure)?;
        for receipt in historical {
            if items
                .iter()
                .any(|entry| entry.kind == wire::OBJECT && entry.association == receipt)
            {
                continue;
            }
            let id = wire::digest(&receipt);
            items.push(wire::Entry {
                kind: wire::ASSOCIATION,
                key: id,
                digest: hash(&receipt, &self.metrics),
                length: receipt.len() as u64,
                association: receipt.clone(),
                completion_objects: 0,
                completion_bytes: 0,
            });
            payloads.push((object_key(&[wire::ASSOCIATION; 32], &id), receipt));
        }
        let frozen_anchor = anchor.freeze_anchor();
        let anchor_entry = check(frozen_anchor.inventory_entry())?;
        let anchor_bytes = check(frozen_anchor.encode())?;
        payloads.push((
            object_key(&[anchor_entry.kind; 32], &anchor_entry.key),
            anchor_bytes,
        ));
        items.push(anchor_entry);
        items.sort_by_key(|entry| (entry.kind, entry.key));
        let inventory = wire::Inventory {
            source: config.slot,
            items,
        };
        check(inventory.verify(&config.enrollment))?;
        Ok((inventory, payloads))
    }
    // Caller holds Store.write after its full audit. Complete funded-term
    // coverage is separately checked before DRAIN, before any changed promise.
    fn migration_freeze_bound(&self, initial: wire::Counts) -> Result<wire::Counts> {
        let all_objects = initial
            .objects
            .checked_add(initial.completion_objects)
            .ok_or(Error::Busy)?;
        let funded = self.required(admission::ACCOUNTING, 128)?;
        // Already-retained ciphertext needs no new P/C/M rows. The
        // locked full audit authenticates these counters; the service
        // preflight below separately verifies the complete funded term.
        let protected_quiescent = self.config.capacity == publication::wire::Capacity::S28LocalV1
            && initial.completion_objects == 0
            && initial.completion_bytes == 0
            && funded[8..40].iter().all(|byte| *byte == 0);
        let protection_objects = if protected_quiescent { 0 } else { all_objects };
        Ok(wire::Counts {
            objects: all_objects,
            bytes: initial
                .bytes
                .checked_add(initial.completion_bytes)
                .ok_or(Error::Busy)?,
            records: initial
                .records
                .checked_add(4)
                .and_then(|n| n.checked_add(4 * initial.completion_objects))
                .and_then(|n| n.checked_add(3 * protection_objects))
                .ok_or(Error::Busy)?,
            metadata_bytes: initial
                .metadata_bytes
                .checked_add(1219)
                .and_then(|n| n.checked_add(1896 * initial.completion_objects))
                .and_then(|n| n.checked_add(1702 * protection_objects))
                .ok_or(Error::Busy)?,
            completion_objects: 0,
            completion_bytes: 0,
        })
    }
    pub fn migration_freeze(
        &self,
        cap: &Capability13,
        intent: &wire::MigrationIntent,
        reservation: &wire::Record,
        proof: &wire::AnchorProof,
    ) -> Result<FrozenPackage> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            self.authorize13(cap, true)?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            check(intent.verify(&config.enrollment))?;
            let id = check(intent.identity())?;
            if let Some(old) = self.read(&mk(14, &check(intent.old.identity())?), 32)? {
                if old != id {
                    return Err(Error::ImmutableConflict);
                }
                let package = self.migration_package(&id, &config)?;
                if check(package.anchor_proof.encode())? != check(proof.encode())?
                    || package.reservation.bytes() != reservation.bytes()
                {
                    return Err(Error::ImmutableConflict);
                }
                self.barrier()?;
                return Ok(package);
            }
            let anchor = self.migration_anchor(proof, &config)?;
            let (head, generation, session, _pending) = self.publication_migration_binding()?;
            if config.slot != intent.survivor
                || anchor.arrangement_identity() != check(intent.old.identity())?
                || anchor.native_head() != head
                || anchor.writer_generation() != generation
                || anchor.session() != session
            {
                return Err(Error::Denied);
            }
            let reserved = check(wire::Record::parse(reservation.bytes(), &config.enrollment))?;
            let fields = reserved.fields();
            if fields.kind != wire::RESERVED
                || fields.actor != intent.target
                || fields.intent != id
                || fields.old != check(intent.old.identity())?
                || fields.new != check(intent.new.identity())?
                || fields.inventory != ZERO
                || fields.mappings != ZERO
                || fields.reservation != ZERO
                || fields.freeze != ZERO
                || fields.ready != ZERO
                || fields.selection != ZERO
                || fields.retention_until != intent.retention_until
            {
                return Err(Error::Denied);
            }
            // A zero-completion promise may not capture any unfinished V row,
            // including an expired one. This check shares the admission mutex
            // with new tickets and precedes the irreversible DRAIN write.
            if fields.counts.completion_objects == 0
                && fields.counts.completion_bytes == 0
                && self.migration_has_unfinished_tickets()?
            {
                return freeze_stage(FreezeStage::PendingObligation, Err(Error::Busy));
            }
            freeze_stage(
                FreezeStage::ReservationEligibility,
                self.migration_eligible(intent, reserved.fields().counts, proof),
            )?;
            let drained = self
                .read(&mk(36, &check(intent.old.identity())?), 32)?
                .is_some();
            let plan = if drained {
                // The first exact DRAIN already accepted the complete future
                // envelope. Completions/protection now consume that envelope;
                // retry must not reserve those same future rows a second time.
                freeze_stage(FreezeStage::RowPlan, self.migration_row_plan(id, 2, 1))?
            } else {
                let (preflight, _) = freeze_stage(
                    FreezeStage::PreflightInventory,
                    self.migration_inventory(&config, &anchor, (intent, FREEZE)),
                )?;
                let initial = check(preflight.counts_for_capacity(self.config.capacity))?;
                let anticipated = self.migration_freeze_bound(initial)?;
                if !reserved.fields().counts.covers(anticipated) {
                    return freeze_envelope_failure(
                        FreezeStage::AnticipatedEnvelope,
                        reserved.fields().counts,
                        anticipated,
                    );
                }
                freeze_stage(
                    FreezeStage::ServicePreflight,
                    self.migration_preflight_service(0, 0, intent.retention_until, 0),
                )?;
                freeze_stage(
                    FreezeStage::RowPlan,
                    self.migration_row_plan(
                        id,
                        2,
                        anticipated
                            .records
                            .checked_add(ROW_PHASE_CONTROL)
                            .ok_or(Error::Busy)?,
                    ),
                )?
            };
            let mut binding = check(proof.encode())?;
            binding.extend(reservation.bytes());
            if freeze_stage(
                FreezeStage::DrainBegin,
                self.migration_drain_begin(intent, wire::digest(&binding), plan),
            )? {
                return freeze_stage(FreezeStage::PendingObligation, Err(Error::Busy));
            }
            freeze_stage(
                FreezeStage::Protect,
                self.migration_protect(id, intent.retention_until, true),
            )?;
            let (inventory, payloads) = freeze_stage(
                FreezeStage::FinalInventory,
                self.migration_inventory(&config, &anchor, (intent, FREEZE)),
            )?;
            freeze_stage(
                FreezeStage::FinalEligibility,
                self.migration_eligible(
                    intent,
                    check(inventory.counts_for_capacity(self.config.capacity))?,
                    proof,
                ),
            )?;
            let counts = check(inventory.counts_for_capacity(self.config.capacity))?;
            if !fields.counts.covers(counts) {
                return freeze_envelope_failure(FreezeStage::FinalEnvelope, fields.counts, counts);
            }
            let mut fields = record_fields(
                intent,
                wire::FROZEN,
                config.slot,
                check(inventory.commitment_for_capacity(self.config.capacity))?,
                counts,
            )?;
            fields.reservation = reserved.identity();
            let freeze = self.migration_sign_target(FREEZE, id, fields, &config)?;
            let package = FrozenPackage {
                intent: intent.clone(),
                inventory,
                reservation: reserved,
                freeze,
                anchor_proof: proof.clone(),
            };
            package.validate(&config.enrollment)?;
            let encoded = package.encode()?;
            let mut batch = WriteBatch::default();
            batch.put(mk(10, &id), check(intent.encode())?);
            batch.put(mk(12, &id), package.freeze.bytes());
            batch.put(mk(16, &id), &encoded);
            batch.put(mk(14, &check(intent.old.identity())?), id);
            for (key, payload) in payloads {
                batch.put(mk(15, &object_key(&id, &key)), payload);
            }
            self.migration_write(batch)?;
            self.audit_inner()?;
            self.migration_package(&id, &config)
        })())
    }
    pub fn migration_export(
        &self,
        cap: &Capability13,
        intent: Id,
        index: u64,
    ) -> Result<(wire::Entry, Vec<u8>)> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            let inventory = if let Some(raw) = self.read(&mk(37, &intent), MAX_PACKAGE)? {
                RetirementView::parse(&raw, &config.enrollment)?.inventory
            } else {
                self.migration_package(&intent, &config)?.inventory
            };
            let entry = inventory
                .items
                .get(usize::try_from(index).map_err(|_| Error::Invalid)?)
                .ok_or(Error::MissingObject)?
                .clone();
            let derived = object_key(&[entry.kind; 32], &entry.key);
            let raw = self.required(&mk(15, &object_key(&intent, &derived)), MAX_METADATA)?;
            if raw.len() as u64 != entry.length || hash(&raw, &self.metrics) != entry.digest {
                return Err(Error::IntegrityFailure);
            }
            self.barrier()?;
            Ok((entry, raw))
        })())
    }
    pub fn migration_begin_import(
        &self,
        cap: &Capability13,
        package: &FrozenPackage,
    ) -> Result<()> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            package.validate(&config.enrollment)?;
            if package.intent.target != config.slot {
                return Err(Error::Denied);
            }
            let id = check(package.intent.identity())?;
            if self.migration_record(11, &id, &config)?.bytes() != package.reservation.bytes() {
                return Err(Error::Denied);
            }
            let encoded = package.encode()?;
            if let Some(saved) = self.read(&mk(16, &id), MAX_PACKAGE)? {
                return if saved == encoded {
                    self.barrier()
                } else {
                    Err(Error::ImmutableConflict)
                };
            }
            let mut batch = WriteBatch::default();
            batch.put(mk(16, &id), encoded);
            batch.put(mk(12, &id), package.freeze.bytes());
            self.migration_write(batch)?;
            self.audit_inner().map(|_| ())
        })())
    }
    pub fn migration_import_metadata(
        &self,
        cap: &Capability13,
        intent: Id,
        kind: u8,
        key: Id,
        raw: &[u8],
    ) -> Result<()> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            let inventory = if let Some(raw) = self.read(&mk(37, &intent), MAX_PACKAGE)? {
                RetirementView::parse(&raw, &config.enrollment)?.inventory
            } else {
                self.migration_package(&intent, &config)?.inventory
            };
            let entry = inventory
                .items
                .iter()
                .find(|entry| entry.kind == kind && entry.key == key)
                .ok_or(Error::Denied)?;
            if kind == wire::OBJECT
                || entry.length != raw.len() as u64
                || hash(raw, &self.metrics) != entry.digest
            {
                return Err(Error::Denied);
            }
            let target = mk(25, &object_key(&intent, &object_key(&[kind; 32], &key)));
            if let Some(saved) = self.read(&target, MAX_METADATA)? {
                return if saved == raw {
                    self.barrier()
                } else {
                    Err(Error::ImmutableConflict)
                };
            }
            let mut batch = WriteBatch::default();
            batch.put(target, raw);
            self.migration_write(batch)?;
            self.audit_inner()?;
            Ok(())
        })())
    }
    pub fn migration_import_object(
        &self,
        cap: &Capability13,
        intent: Id,
        object: Id,
        bytes: &[u8],
    ) -> Result<Receipt> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            let package = self.migration_package(&intent, &config)?;
            if package.intent.target != config.slot {
                return Err(Error::Denied);
            }
            let entry = package
                .inventory
                .items
                .iter()
                .find(|entry| entry.kind == wire::OBJECT && entry.key == object)
                .ok_or(Error::Denied)?;
            if entry.length != bytes.len() as u64 || entry.digest != hash(bytes, &self.metrics) {
                return Err(Error::ImmutableConflict);
            }
            let source_pin = Pin::new(
                config.enrollment.network,
                config.enrollment.domains[package.inventory.source as usize].key,
                &self.metrics,
            )?;
            let source = Receipt::verify(
                &entry.association,
                &source_pin,
                &config.enrollment.namespaces[package.inventory.source as usize],
                &object,
                &self.metrics,
            )?;
            source.verify_bytes(bytes, &self.metrics)?;
            if let Some(saved) = self.read(&mk(17, &object_key(&intent, &object)), 1024)? {
                let mut reader = Reader::new(&saved);
                if reader.id()? != intent || reader.blob(318)? != source.bytes() {
                    return Err(Error::ImmutableConflict);
                }
                let destination = reader.blob(318)?;
                reader.end()?;
                let (receipt, stored) = self.association(&object)?;
                if destination != receipt.bytes() || stored != bytes {
                    return Err(Error::IntegrityFailure);
                }
                self.barrier()?;
                return Ok(receipt);
            }
            let staging = mk(26, &object_key(&intent, &object));
            if let Some(saved) = self.read(&staging, self.config.capacity.max_object())? {
                if saved != bytes {
                    return Err(Error::ImmutableConflict);
                }
            } else {
                let mut batch = WriteBatch::default();
                batch.put(&staging, bytes);
                self.migration_write(batch)?;
            }
            self.migration_pause(1, intent)?;
            // This first persistence point is independently resumable after a
            // child interruption; it cannot make the destination READY.
            #[cfg(test)]
            if let Some(hook) = &self.hook {
                hook(super::super::Stage::AfterMigrationObjectSync)?;
            }
            let receipt = self.migration_materialize(
                intent,
                &source,
                bytes,
                mk(17, &object_key(&intent, &object)),
                package.intent.retention_until,
            )?;
            self.migration_protect(intent, package.intent.retention_until, false)?;
            let mut batch = WriteBatch::default();
            batch.delete(staging);
            self.migration_write(batch)?;
            self.audit_inner()?;
            Ok(receipt)
        })())
    }
}

impl Store {
    fn migration_translation(&self, package: &FrozenPackage) -> Result<wire::Translation> {
        let config = self.migration_config()?.ok_or(Error::Denied)?;
        let mut entries = Vec::new();
        for item in &package.inventory.items {
            if item.kind != wire::OBJECT && item.kind != wire::ASSOCIATION {
                continue;
            }
            let source_slot = config
                .enrollment
                .domains
                .iter()
                .position(|d| item.association[42..74] == d.service)
                .ok_or(Error::Denied)? as u8;
            let source_digest: Id = item.association[206..238]
                .try_into()
                .map_err(|_| Error::IntegrityFailure)?;
            let object = package
                .inventory
                .items
                .iter()
                .find(|candidate| {
                    candidate.kind == wire::OBJECT && candidate.digest == source_digest
                })
                .ok_or(Error::Denied)?
                .key;
            let (destination, bytes) = self.association(&object)?;
            if hash(&bytes, &self.metrics) != destination.fields().digest {
                return Err(Error::IntegrityFailure);
            }
            entries.push(wire::Mapping {
                source_slot,
                source: item.association.clone(),
                target_slot: config.slot,
                destination: destination.bytes().to_vec(),
            });
        }
        entries.sort_by(|a, b| a.source.cmp(&b.source));
        let translation = wire::Translation { entries };
        check(translation.verify(&config.enrollment, &package.intent, &package.inventory))?;
        Ok(translation)
    }
    fn migration_check_ready(&self, package: &FrozenPackage) -> Result<wire::Translation> {
        let intent = check(package.intent.identity())?;
        let mut objects = BTreeSet::new();
        for entry in &package.inventory.items {
            if entry.kind == wire::OBJECT {
                if self
                    .read(
                        &super::key(b'O', &[&self.config.namespace, &entry.key]),
                        self.config.capacity.max_object(),
                    )?
                    .is_none()
                {
                    return Err(Error::Busy);
                }
                let (receipt, bytes) = self.association(&entry.key)?;
                if receipt.fields().digest != entry.digest || bytes.len() as u64 != entry.length {
                    return Err(Error::IntegrityFailure);
                }
                objects.insert(entry.key);
            } else {
                let derived = object_key(&[entry.kind; 32], &entry.key);
                let bytes = self
                    .read(&mk(25, &object_key(&intent, &derived)), MAX_METADATA)?
                    .ok_or(Error::Busy)?;
                if bytes.len() as u64 != entry.length || hash(&bytes, &self.metrics) != entry.digest
                {
                    return Err(Error::IntegrityFailure);
                }
            }
        }
        self.migration_import_protected(&objects, package.intent.retention_until)?;
        self.migration_translation(package)
    }
    pub fn migration_ready(
        &self,
        cap: &Capability13,
        intent: Id,
    ) -> Result<(wire::Record, wire::Translation)> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            let package = self.migration_package(&intent, &config)?;
            if config.slot != package.intent.target {
                return Err(Error::Denied);
            }
            if let Some(raw) = self.read(&mk(18, &intent), 512)? {
                let translation = self.migration_check_ready(&package)?;
                let record = check(wire::Record::parse(&raw, &config.enrollment))?;
                if record.fields().mappings != check(translation.identity())? {
                    return Err(Error::IntegrityFailure);
                }
                self.barrier()?;
                return Ok((record, translation));
            }
            self.migration_protect(intent, package.intent.retention_until, true)?;
            let translation = self.migration_check_ready(&package)?;
            let mut fields = record_fields(
                &package.intent,
                wire::READY,
                config.slot,
                check(
                    package
                        .inventory
                        .commitment_for_capacity(self.config.capacity),
                )?,
                check(package.inventory.counts_for_capacity(self.config.capacity))?,
            )?;
            fields.reservation = package.reservation.identity();
            fields.freeze = package.freeze.identity();
            fields.mappings = check(translation.identity())?;
            let record = self.migration_sign_target(READY, intent, fields, &config)?;
            let mut batch = WriteBatch::default();
            batch.put(mk(18, &intent), record.bytes());
            batch.put(mk(29, &intent), check(translation.encode())?);
            self.migration_write(batch)?;
            self.audit_inner()?;
            #[cfg(test)]
            if let Some(hook) = &self.hook {
                hook(super::super::Stage::AfterMigrationReadySync)?;
            }
            self.migration_pause(2, intent)?;
            Ok((self.migration_record(18, &intent, &config)?, translation))
        })())
    }
    pub fn migration_select(
        &self,
        cap: &Capability13,
        intent: Id,
        ready: &wire::Record,
        translation: &wire::Translation,
    ) -> Result<wire::Record> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            let package = self.migration_package(&intent, &config)?;
            if config.slot != package.intent.survivor {
                return Err(Error::Denied);
            }
            let ready = check(wire::Record::parse(ready.bytes(), &config.enrollment))?;
            check(translation.verify(&config.enrollment, &package.intent, &package.inventory))?;
            let f = ready.fields();
            if f.kind != wire::READY
                || f.actor != package.intent.target
                || f.intent != intent
                || f.old != check(package.intent.old.identity())?
                || f.new != check(package.intent.new.identity())?
                || f.ready != ZERO
                || f.selection != ZERO
                || f.inventory
                    != check(
                        package
                            .inventory
                            .commitment_for_capacity(self.config.capacity),
                    )?
                || f.counts != check(package.inventory.counts_for_capacity(self.config.capacity))?
                || f.reservation != package.reservation.identity()
                || f.freeze != package.freeze.identity()
                || f.mappings != check(translation.identity())?
                || f.retention_until != package.intent.retention_until
            {
                return Err(Error::Denied);
            }
            if let Some(raw) = self.read(&mk(19, &intent), 512)? {
                let selected = check(wire::Record::parse(&raw, &config.enrollment))?;
                if selected.fields().ready != ready.identity() {
                    return Err(Error::ImmutableConflict);
                }
                self.barrier()?;
                return Ok(selected);
            }
            let anchor = self.migration_anchor(&package.anchor_proof, &config)?;
            check(anchor.activation_state())?;
            let (head, generation, session, pending) = self.publication_migration_binding()?;
            if pending != ZERO
                || head != anchor.native_head()
                || generation != anchor.writer_generation()
                || session != anchor.session()
            {
                return Err(Error::Denied);
            }
            let objects = package
                .inventory
                .items
                .iter()
                .filter(|i| i.kind == wire::OBJECT)
                .map(|i| i.key)
                .collect();
            self.migration_import_protected(&objects, package.intent.retention_until)?;
            let mut fields = f.clone();
            fields.kind = wire::SELECTED;
            fields.actor = config.slot;
            fields.ready = ready.identity();
            let selected = self.migration_sign_target(SELECT, intent, fields, &config)?;
            let mut batch = WriteBatch::default();
            batch.put(mk(18, &intent), ready.bytes());
            batch.put(mk(19, &intent), selected.bytes());
            batch.put(mk(29, &intent), check(translation.encode())?);
            self.migration_write(batch)?;
            self.audit_inner()?;
            self.migration_pause(3, intent)?;
            self.migration_record(19, &intent, &config)
        })())
    }
    pub fn migration_ack(
        &self,
        cap: &Capability13,
        intent: Id,
        selected: &wire::Record,
    ) -> Result<wire::Record> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            let package = self.migration_package(&intent, &config)?;
            let selected = check(wire::Record::parse(selected.bytes(), &config.enrollment))?;
            let ready = self.migration_record(18, &intent, &config)?;
            let f = selected.fields();
            if config.slot != package.intent.target
                || f.kind != wire::SELECTED
                || f.actor != package.intent.survivor
                || f.ready != ready.identity()
                || f.intent != intent
                || f.old != check(package.intent.old.identity())?
                || f.new != check(package.intent.new.identity())?
                || f.retention_until != package.intent.retention_until
                || f.selection != ZERO
                || f.inventory != ready.fields().inventory
                || f.reservation != package.reservation.identity()
                || f.freeze != package.freeze.identity()
                || f.mappings != ready.fields().mappings
                || f.counts != ready.fields().counts
            {
                return Err(Error::Denied);
            }
            if let Some(raw) = self.read(&mk(20, &intent), 512)? {
                let ack = check(wire::Record::parse(&raw, &config.enrollment))?;
                if ack.fields().selection != selected.identity() {
                    return Err(Error::ImmutableConflict);
                }
                self.barrier()?;
                return Ok(ack);
            }
            self.migration_check_ready(&package)?;
            let mut fields = f.clone();
            fields.kind = wire::ACK;
            fields.actor = config.slot;
            fields.selection = selected.identity();
            let ack = self.migration_sign_target(ACCEPT_SELECTION, intent, fields, &config)?;
            let mut batch = WriteBatch::default();
            batch.put(mk(19, &intent), selected.bytes());
            batch.put(mk(20, &intent), ack.bytes());
            self.migration_write(batch)?;
            self.audit_inner()?;
            self.migration_pause(4, intent)?;
            self.migration_record(20, &intent, &config)
        })())
    }
    pub fn migration_activate(&self, cap: &Capability13, proof: &wire::AnchorProof) -> Result<Id> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            let anchor = self.migration_anchor(proof, &config)?;
            check(anchor.activation_state())?;
            let arrangement = anchor.arrangement_identity();
            if !anchor
                .pair()
                .domains
                .iter()
                .any(|d| d.service == *self.pin().service())
            {
                return Err(Error::Denied);
            }
            if let Some(existing) = self.read(ACTIVE, 32)? {
                if existing == arrangement {
                    if self.migration_live_rows()?.is_none() {
                        self.barrier()?;
                        return Ok(arrangement);
                    }
                    let mut batch = WriteBatch::default();
                    self.migration_finish_activation_rows(&mut batch, arrangement)?;
                    self.migration_write(batch)?;
                    return Ok(arrangement);
                }
                let current: Id = existing.try_into().map_err(|_| Error::IntegrityFailure)?;
                if !anchor.contains_arrangement(
                    current,
                    anchor
                        .arrangement_generation()
                        .checked_sub(1)
                        .ok_or(Error::Denied)?,
                ) {
                    return Err(Error::Stale);
                }
            } else if anchor.arrangement_generation() != 0 {
                let transition = proof
                    .epochs
                    .get(proof.epochs.len().checked_sub(2).ok_or(Error::Denied)?)
                    .and_then(|e| e.transition.as_ref())
                    .ok_or(Error::Denied)?;
                if transition.intent.target != config.slot {
                    return Err(Error::Denied);
                }
            }
            if anchor.arrangement_generation() > 0 {
                let transition = proof.epochs[proof.epochs.len() - 2]
                    .transition
                    .as_ref()
                    .ok_or(Error::Denied)?;
                let id = check(transition.intent.identity())?;
                let own = if config.slot == transition.intent.survivor {
                    self.migration_record(19, &id, &config)?
                } else {
                    self.migration_record(20, &id, &config)?
                };
                let index = if config.slot == transition.intent.survivor {
                    3
                } else {
                    4
                };
                if own.bytes() != transition.records[index] {
                    return Err(Error::Denied);
                }
                let package = self.migration_package(&id, &config)?;
                if check(
                    package
                        .inventory
                        .commitment_for_capacity(self.config.capacity),
                )? != check(
                    transition
                        .inventory
                        .commitment_for_capacity(self.config.capacity),
                )? {
                    return Err(Error::Denied);
                }
            }
            let mut raw = self.clock.seconds()?.to_be_bytes().to_vec();
            blob(&mut raw, &check(proof.encode())?)?;
            let mut batch = WriteBatch::default();
            batch.put(mk(32, &arrangement), raw);
            batch.put(ACTIVE, arrangement);
            batch.put(mk(31, &ZERO), &proof.directory);
            self.migration_finish_activation_rows(&mut batch, arrangement)?;
            self.migration_write(batch)?;
            self.audit_inner()?;
            Ok(arrangement)
        })())
    }
}

impl Store {
    pub fn migration_discover(&self, cap: &Capability13) -> Result<Vec<u8>> {
        self.authorize13(cap, false)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            let mut out = Vec::new();
            blob(&mut out, &check(config.enrollment.encode())?)?;
            let proof = match self.read(ACTIVE, 32)? {
                Some(id) => {
                    let id = id.try_into().map_err(|_| Error::IntegrityFailure)?;
                    let raw = self.required(&mk(32, &id), wire::MAX_PROOF_BYTES + 12)?;
                    let mut reader = Reader::new(&raw);
                    reader.u64()?;
                    reader.blob(wire::MAX_PROOF_BYTES)?.to_vec()
                }
                None => Vec::new(),
            };
            let proof = if proof.is_empty() {
                proof
            } else {
                let mut current = check(wire::AnchorProof::parse(&proof))?;
                if config.enrollment.capacity == publication::wire::Capacity::S28LocalV1 {
                    let floor = self.required(&mk(31, &ZERO), pndr_directory::MAX_ROSTER_BYTES)?;
                    let mut trust = pndr_directory::DirectoryTrust::from_retained(
                        config.enrollment.network,
                        config.enrollment.directory_key,
                        &floor,
                    )
                    .map_err(|_| Error::IntegrityFailure)?;
                    let now = self.clock.seconds()?;
                    check(config.enrollment.verify_directory(
                        trust.verify(&floor, now).map_err(|_| Error::Denied)?,
                        now,
                    ))?;
                    // Public discovery carries the current signed directory;
                    // immutable historical m32 activation bytes stay intact.
                    current.directory = floor;
                }
                let history = self.publication_history_data()?;
                let epoch = current.epochs.last_mut().ok_or(Error::IntegrityFailure)?;
                for transaction in history {
                    let encoded = transaction
                        .statement
                        .encode()
                        .map_err(|_| Error::IntegrityFailure)?;
                    let item = wire::HistoryProof {
                        statement: encoded,
                        records: transaction
                            .records
                            .iter()
                            .map(|record| record.bytes().to_vec())
                            .collect(),
                    };
                    if let Some(existing) = epoch
                        .history
                        .iter_mut()
                        .find(|previous| previous.statement == item.statement)
                    {
                        if existing.records.len() > item.records.len()
                            || !existing
                                .records
                                .iter()
                                .zip(&item.records)
                                .all(|(a, b)| a == b)
                        {
                            return Err(Error::IntegrityFailure);
                        }
                        *existing = item;
                    } else {
                        epoch.history.push(item);
                    }
                }
                check(current.encode())?
            };
            blob(&mut out, &proof)?;
            let mut transitions = Vec::new();
            let mut iterator = self.db.raw_iterator();
            iterator.seek(b"m\x01\x13");
            while iterator.valid() && iterator.key().is_some_and(|k| k.starts_with(b"m\x01\x13")) {
                if transitions.len() >= 2 {
                    return Err(Error::IntegrityFailure);
                }
                transitions.push(iterator.value().ok_or(Error::IntegrityFailure)?.to_vec());
                iterator.next();
            }
            iterator.status().map_err(|_| Error::IntegrityFailure)?;
            out.push(transitions.len() as u8);
            for raw in transitions {
                blob(&mut out, &raw)?;
            }
            self.barrier()?;
            Ok(out)
        })())
    }
    /// Retirement requires the departing actor's own frozen census and both
    /// selected services' readback promises. The old incomplete API fails closed.
    pub fn migration_retirement(
        &self,
        cap: &Capability13,
        _intent: Id,
        _proof: &wire::AnchorProof,
    ) -> Result<Vec<u8>> {
        self.authorize13(cap, true)?;
        Err(Error::Denied)
    }
    pub(super) fn migration_audit(&self) -> Result<()> {
        let Some(config) = self.migration_config()? else {
            let mut iterator = self.db.raw_iterator();
            iterator.seek(b"m\x01");
            if iterator.valid() && iterator.key().is_some_and(|k| k.starts_with(b"m\x01")) {
                return Err(Error::IntegrityFailure);
            }
            return iterator.status().map_err(|_| Error::IntegrityFailure);
        };
        let mut rows = 0u64;
        let mut metadata = 0u64;
        let mut iterator = self.db.raw_iterator();
        iterator.seek(b"m\x01");
        while iterator.valid() && iterator.key().is_some_and(|k| k.starts_with(b"m\x01")) {
            rows = rows.checked_add(1).ok_or(Error::IntegrityFailure)?;
            let key = iterator.key().ok_or(Error::IntegrityFailure)?;
            let value = iterator.value().ok_or(Error::IntegrityFailure)?;
            if key.len() != 3 && key.len() != 35 {
                return Err(Error::IntegrityFailure);
            }
            let kind = key[2];
            // Snapshot/staging ciphertext has an explicit separate payload quota;
            // it is never described as filesystem/WAL allocation.
            if !matches!(kind, 15 | 26) {
                metadata = metadata
                    .checked_add((key.len() + value.len()) as u64)
                    .ok_or(Error::IntegrityFailure)?;
            }
            match kind {
                0 => {
                    if key != CONFIG {
                        return Err(Error::IntegrityFailure);
                    }
                }
                1 => {
                    if key != SPENT || value.len() != 8 {
                        return Err(Error::IntegrityFailure);
                    }
                }
                2 => {
                    if key != ACTIVE || value.len() != 32 {
                        return Err(Error::IntegrityFailure);
                    }
                }
                10 => {
                    let intent = check(wire::MigrationIntent::parse(value))?;
                    check(intent.verify(&config.enrollment))?;
                    if key[3..] != check(intent.identity())? {
                        return Err(Error::IntegrityFailure);
                    }
                }
                11 | 12 | 18 | 19 | 20 => {
                    let record = check(wire::Record::parse(value, &config.enrollment))?;
                    if key[3..] != record.fields().intent {
                        return Err(Error::IntegrityFailure);
                    }
                }
                14 => {
                    if value.len() != 32 {
                        return Err(Error::IntegrityFailure);
                    }
                    let id: Id = value.try_into().map_err(|_| Error::IntegrityFailure)?;
                    let intent = self.migration_intent(&id)?;
                    if key[3..] != check(intent.old.identity())? {
                        return Err(Error::IntegrityFailure);
                    }
                }
                15 | 25 | 26 => {
                    if value.len() > wire::max_metadata_bytes(config.enrollment.capacity) as usize {
                        return Err(Error::IntegrityFailure);
                    }
                }
                16 => {
                    let package = FrozenPackage::parse(value, &config.enrollment)?;
                    if key[3..] != check(package.intent.identity())? {
                        return Err(Error::IntegrityFailure);
                    }
                }
                17 => {
                    let mut reader = Reader::new(value);
                    let id = reader.id()?;
                    let source = reader.blob(318)?;
                    let destination = reader.blob(318)?;
                    reader.end()?;
                    if source.len() != 318 || destination.len() != 318 {
                        return Err(Error::IntegrityFailure);
                    }
                    let object: Id = destination[170..202]
                        .try_into()
                        .map_err(|_| Error::IntegrityFailure)?;
                    let (receipt, _) = self.association(&object)?;
                    if receipt.bytes() != destination || key[3..] != object_key(&id, &object) {
                        return Err(Error::IntegrityFailure);
                    }
                }
                29 => {
                    check(wire::Translation::parse(value))?;
                }
                30 => {
                    if value.len() > 2048 || !value.starts_with(b"PNDRM13-RETIREMENT-ELIGIBLE\x01")
                    {
                        return Err(Error::IntegrityFailure);
                    }
                }
                47 => {
                    let id: Id = key[3..].try_into().map_err(|_| Error::IntegrityFailure)?;
                    self.migration_retirement_audit(id, value, &config)?;
                }
                37 => {
                    RetirementView::parse(value, &config.enrollment)?;
                }
                38 => {
                    let mut reader = Reader::new(value);
                    RetirementView::parse(reader.blob(MAX_PACKAGE)?, &config.enrollment)?;
                    check(wire::AnchorProof::parse(
                        reader.blob(wire::MAX_PROOF_BYTES)?,
                    ))?;
                    reader.end()?;
                }
                39 => {
                    check(wire::Record::parse(value, &config.enrollment))?;
                }
                46 => {
                    if key.len() != 35 {
                        return Err(Error::IntegrityFailure);
                    }
                    RowEnvelope::parse(value, config.profile.metadata_records)?;
                }
                44 | 45 => {
                    let fields = presign_fields(value, self.config.capacity)?;
                    if key.len() != 35
                        || fields.enrollment != check(config.enrollment.identity())?
                        || fields.actor != config.slot
                        || (kind == 45
                            && (fields.kind != wire::RESERVED || key[3..] != fields.intent))
                    {
                        return Err(Error::IntegrityFailure);
                    }
                }
                42 | 43 => {
                    if key.len() != 35 || value.len() != 32 {
                        return Err(Error::IntegrityFailure);
                    }
                }
                40 => {
                    if value.len() != 16 {
                        return Err(Error::IntegrityFailure);
                    }
                }
                41 => {
                    let mut reader = Reader::new(value);
                    reader.id()?;
                    reader.blob(318)?;
                    reader.blob(318)?;
                    reader.end()?;
                }
                35 => {
                    if value.len() != 318 || key[3..] != wire::digest(value) {
                        return Err(Error::IntegrityFailure);
                    }
                }
                36 => {
                    if value.len() != 32 {
                        return Err(Error::IntegrityFailure);
                    }
                }
                31 => {
                    if key != mk(31, &ZERO) {
                        return Err(Error::IntegrityFailure);
                    }
                    pndr_directory::DirectoryTrust::from_retained(
                        config.enrollment.network,
                        config.enrollment.directory_key,
                        value,
                    )
                    .map_err(|_| Error::IntegrityFailure)?;
                }
                32 => {
                    let id: Id = key[3..].try_into().map_err(|_| Error::IntegrityFailure)?;
                    self.migration_publication_context_for(id)?;
                }
                _ => return Err(Error::IntegrityFailure),
            }
            iterator.next();
        }
        iterator.status().map_err(|_| Error::IntegrityFailure)?;
        if rows > config.profile.metadata_records || metadata > config.profile.metadata_bytes {
            return Err(Error::IntegrityFailure);
        }
        Ok(())
    }
}

pub const ACTIVATE: u8 = 12;
pub struct Header13 {
    pub op: u8,
    pub capability: Capability13,
    pub query: Id,
    pub length: usize,
}
impl Header13 {
    pub fn parse(declared: usize, raw: &[u8], pin: &Pin) -> Result<Self> {
        if raw.len() != HEADER
            || raw.get(..9) != Some(b"PNDRM13Q\x01")
            || declared < HEADER
            || declared > MAX_FRAME
        {
            return Err(Error::Invalid);
        }
        let op = raw[9];
        if !(DISCOVER..=RETIREMENT_COPY).contains(&op) {
            return Err(Error::Invalid);
        }
        let capability = Capability13::parse(&raw[10..10 + CAP_LEN], pin)?;
        let query = raw[10 + CAP_LEN..42 + CAP_LEN]
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let length = u32::from_be_bytes(raw[42 + CAP_LEN..].try_into().map_err(|_| Error::Invalid)?)
            as usize;
        if length > MAX_BODY || HEADER + length != declared {
            return Err(Error::Invalid);
        }
        Ok(Self {
            op,
            capability,
            query,
            length,
        })
    }
}
pub fn request(op: u8, cap: &Capability13, query: Id, body: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    if !(DISCOVER..=RETIREMENT_COPY).contains(&op) || body.len() > MAX_BODY {
        return Err(Error::Invalid);
    }
    let mut raw = Zeroizing::new(((HEADER + body.len()) as u32).to_be_bytes().to_vec());
    raw.extend(b"PNDRM13Q\x01");
    raw.push(op);
    raw.extend(cap.bytes());
    raw.extend(query);
    raw.extend((body.len() as u32).to_be_bytes());
    raw.extend(body);
    Ok(raw)
}
pub(crate) fn response(op: u8, query: &Id, result: Result<Vec<u8>>) -> Zeroizing<Vec<u8>> {
    let (status, body) = match result {
        Ok(body) => (0, body),
        Err(error) => (error as u8, Vec::new()),
    };
    let mut out = Zeroizing::new(Vec::new());
    out.extend(((9 + 1 + 32 + 1 + 4 + body.len()) as u32).to_be_bytes());
    out.extend(b"PNDRM13A\x01");
    out.push(op);
    out.extend(query);
    out.push(status);
    out.extend((body.len() as u32).to_be_bytes());
    out.extend(body);
    out
}
pub fn response_body<'a>(raw: &'a [u8], op: u8, query: &Id) -> Result<&'a [u8]> {
    if raw.len() < 51 || raw[4..13] != *b"PNDRM13A\x01" || raw[13] != op || raw[14..46] != *query {
        return Err(Error::Invalid);
    }
    let declared = u32::from_be_bytes(raw[..4].try_into().map_err(|_| Error::Invalid)?) as usize;
    let length = u32::from_be_bytes(raw[47..51].try_into().map_err(|_| Error::Invalid)?) as usize;
    if declared + 4 != raw.len() || length + 51 != raw.len() {
        return Err(Error::Invalid);
    }
    if raw[46] != 0 {
        return Err(if raw[46] == 9 {
            Error::Stale
        } else {
            Error::from_byte(raw[46]).ok_or(Error::Invalid)?
        });
    }
    Ok(&raw[51..])
}
impl Store {
    pub fn handle13(&self, header: &Header13, body: &[u8]) -> Result<Vec<u8>> {
        self.authorize13(
            &header.capability,
            !matches!(header.op, DISCOVER | ADMISSION | AUDIT)
                && !(header.op == RETIREMENT_COPY
                    && body
                        .first()
                        .is_some_and(|subtype| matches!(*subtype, 3 | 4))),
        )?;
        if body.len() != header.length {
            return Err(Error::Invalid);
        }
        let mut reader = Reader::new(body);
        let config = self.migration_config()?.ok_or(Error::Denied)?;
        match header.op {
            AUDIT => {
                reader.end()?;
                Ok(self.migration_accounting(&header.capability)?.encode())
            }
            DRAIN => {
                let intent = check(wire::MigrationIntent::parse(reader.blob(4096)?))?;
                let proof = check(wire::AnchorProof::parse(
                    reader.blob(wire::MAX_PROOF_BYTES)?,
                ))?;
                reader.end()?;
                self.migration_drain_departing(&header.capability, &intent, &proof)?
                    .encode()
            }
            RETIREMENT_COPY => {
                let subtype = reader.byte()?;
                let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
                self.guarded((|| {
                    self.audit_inner()?;
                    self.authorize13(&header.capability, !matches!(subtype, 3 | 4))?;
                    match subtype {
                        0 => {
                            let view = RetirementView::parse(
                                reader.blob(MAX_PACKAGE)?,
                                &config.enrollment,
                            )?;
                            let proof = check(wire::AnchorProof::parse(
                                reader.blob(wire::MAX_PROOF_BYTES)?,
                            ))?;
                            reader.end()?;
                            Ok(self
                                .migration_retirement_copy_begin(&view, &proof)?
                                .to_vec())
                        }
                        1 => {
                            let id = reader.id()?;
                            let index = reader.u64()?;
                            let raw = reader.blob(MAX_METADATA)?;
                            reader.end()?;
                            self.migration_retirement_copy_item(id, index, raw)?;
                            self.audit_inner()?;
                            Ok(Vec::new())
                        }
                        2 => {
                            let id = reader.id()?;
                            reader.end()?;
                            let (record, mapping) = self.migration_retirement_copy_ready(id)?;
                            let mut out = Vec::new();
                            blob(&mut out, record.bytes())?;
                            blob(&mut out, &check(mapping.encode())?)?;
                            self.audit_inner()?;
                            Ok(out)
                        }
                        3 => {
                            let index = reader.byte()?;
                            reader.end()?;
                            self.migration_retirement_copy_discover(index)
                        }
                        4 => {
                            let id = reader.id()?;
                            let index = reader.u64()?;
                            reader.end()?;
                            self.migration_retirement_copy_metadata(id, index)
                        }
                        _ => Err(Error::Invalid),
                    }
                })())
            }
            DISCOVER => {
                reader.end()?;
                self.migration_discover(&header.capability)
            }
            RESERVE_IMPORT => {
                let intent = check(wire::MigrationIntent::parse(reader.blob(4096)?))?;
                let counts = read_counts(&mut reader, self.config.capacity)?;
                let proof = check(wire::AnchorProof::parse(
                    reader.blob(wire::MAX_PROOF_BYTES)?,
                ))?;
                reader.end()?;
                if header.query != check(intent.identity())? {
                    return Err(Error::Denied);
                }
                Ok(self
                    .migration_reserve(&header.capability, &intent, counts, &proof)?
                    .bytes()
                    .to_vec())
            }
            FREEZE => {
                let intent = check(wire::MigrationIntent::parse(reader.blob(4096)?))?;
                let reserved = check(wire::Record::parse(reader.blob(512)?, &config.enrollment))?;
                let proof = check(wire::AnchorProof::parse(
                    reader.blob(wire::MAX_PROOF_BYTES)?,
                ))?;
                reader.end()?;
                if header.query != check(intent.identity())? {
                    return Err(Error::Denied);
                }
                self.migration_freeze(&header.capability, &intent, &reserved, &proof)?
                    .encode()
            }
            EXPORT_PAGE => {
                let intent = reader.id()?;
                let index = reader.u64()?;
                reader.end()?;
                let (entry, payload) = self.migration_export(&header.capability, intent, index)?;
                let mut out = vec![entry.kind];
                out.extend(entry.key);
                blob(&mut out, &payload)?;
                Ok(out)
            }
            IMPORT_METADATA => {
                match reader.byte()? {
                    0 => {
                        let package =
                            FrozenPackage::parse(reader.blob(MAX_PACKAGE)?, &config.enrollment)?;
                        reader.end()?;
                        self.migration_begin_import(&header.capability, &package)?;
                    }
                    1 => {
                        let intent = reader.id()?;
                        let kind = reader.byte()?;
                        let key = reader.id()?;
                        let raw = reader.blob(MAX_METADATA)?;
                        reader.end()?;
                        self.migration_import_metadata(&header.capability, intent, kind, key, raw)?;
                    }
                    _ => return Err(Error::Invalid),
                };
                Ok(Vec::new())
            }
            IMPORT_OBJECT => {
                let intent = reader.id()?;
                let object = reader.id()?;
                let bytes = reader.blob(self.config.capacity.max_object())?;
                reader.end()?;
                Ok(self
                    .migration_import_object(&header.capability, intent, object, bytes)?
                    .bytes()
                    .to_vec())
            }
            READY => {
                let intent = reader.id()?;
                reader.end()?;
                let (record, translation) = self.migration_ready(&header.capability, intent)?;
                let mut out = Vec::new();
                blob(&mut out, record.bytes())?;
                blob(&mut out, &check(translation.encode())?)?;
                Ok(out)
            }
            SELECT => {
                let intent = reader.id()?;
                let ready = check(wire::Record::parse(reader.blob(512)?, &config.enrollment))?;
                let translation =
                    check(wire::Translation::parse(reader.blob(wire::MAX_WIRE_BYTES)?))?;
                reader.end()?;
                Ok(self
                    .migration_select(&header.capability, intent, &ready, &translation)?
                    .bytes()
                    .to_vec())
            }
            ACCEPT_SELECTION => {
                let intent = reader.id()?;
                let selected = check(wire::Record::parse(reader.blob(512)?, &config.enrollment))?;
                reader.end()?;
                Ok(self
                    .migration_ack(&header.capability, intent, &selected)?
                    .bytes()
                    .to_vec())
            }
            RETIREMENT_CHECK => {
                let intent = reader.id()?;
                let proof = check(wire::AnchorProof::parse(
                    reader.blob(wire::MAX_PROOF_BYTES)?,
                ))?;
                if reader.at < reader.bytes.len() {
                    let one = check(wire::Record::parse(reader.blob(451)?, &config.enrollment))?;
                    let map_one =
                        check(wire::Translation::parse(reader.blob(wire::MAX_WIRE_BYTES)?))?;
                    let two = check(wire::Record::parse(reader.blob(451)?, &config.enrollment))?;
                    let map_two =
                        check(wire::Translation::parse(reader.blob(wire::MAX_WIRE_BYTES)?))?;
                    reader.end()?;
                    self.migration_retirement_messages(
                        &header.capability,
                        intent,
                        &proof,
                        [(&one, &map_one), (&two, &map_two)],
                    )
                } else {
                    reader.end()?;
                    self.migration_retirement(&header.capability, intent, &proof)
                }
            }
            RETAIN_ASSOCIATIONS => {
                let count = usize::from(u16::from_be_bytes(reader.take(2)?.try_into().unwrap()));
                if !(1..=RETAIN_ASSOCIATIONS_MAX_COUNT).contains(&count) {
                    return Err(Error::Invalid);
                }
                let mut receipts = Vec::with_capacity(count);
                for _ in 0..count {
                    receipts.push(reader.blob(318)?);
                }
                reader.end()?;
                self.migration_retain_associations(&header.capability, &receipts)?;
                Ok(Vec::new())
            }
            ACTIVATE => {
                let proof = check(wire::AnchorProof::parse(
                    reader.blob(wire::MAX_PROOF_BYTES)?,
                ))?;
                reader.end()?;
                Ok(self
                    .migration_activate(&header.capability, &proof)?
                    .to_vec())
            }
            ADMISSION => {
                let arrangement = reader.id()?;
                let raw = reader.blob(admission::MAX_FRAME + 4)?;
                reader.end()?;
                let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
                self.guarded((|| {
                    self.audit_inner()?;
                    self.authorize13(&header.capability, false)?;
                    let completion = self.migration_exact_completion(raw)?;
                    if !completion {
                        self.migration_check_write()?;
                    }
                    let context = self.migration_publication_context()?.ok_or(Error::Denied)?;
                    if context.arrangement != arrangement || (!context.ready && !completion) {
                        return Err(Error::Stale);
                    }
                    self.migration_admission_inner(raw)
                })())
            }
            _ => Err(Error::Invalid),
        }
    }
}

pub const RETAIN_ASSOCIATIONS: u8 = 13;
pub const RETAIN_ASSOCIATIONS_MAX_COUNT: usize = wire::MAX_OBJECTS as usize;
impl Store {
    /// Preserve genuine historical receipts in one freshly audited batch. Every
    /// matching ciphertext must exist locally; this grants no READ or authority.
    pub fn migration_retain_associations(&self, cap: &Capability13, raws: &[&[u8]]) -> Result<()> {
        if raws.is_empty() || raws.len() > RETAIN_ASSOCIATIONS_MAX_COUNT {
            return Err(Error::Invalid);
        }
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            let mut distinct = BTreeSet::new();
            let mut wanted = BTreeMap::<_, Vec<Receipt>>::new();
            let mut batch = WriteBatch::default();
            let mut changed = false;
            for &raw in raws {
                if raw.len() != 318 || !distinct.insert(raw) {
                    return Err(Error::Invalid);
                }
                let slot = config
                    .enrollment
                    .domains
                    .iter()
                    .position(|d| raw[42..74] == d.service)
                    .ok_or(Error::Denied)?;
                let pin = Pin::new(
                    config.enrollment.network,
                    config.enrollment.domains[slot].key,
                    &self.metrics,
                )?;
                let receipt = Receipt::verify(
                    raw,
                    &pin,
                    &config.enrollment.namespaces[slot],
                    &raw[170..202].try_into().map_err(|_| Error::Invalid)?,
                    &self.metrics,
                )?;
                let key = mk(35, &wire::digest(raw));
                if let Some(saved) = self.read(&key, 318)? {
                    if saved != raw {
                        return Err(Error::ImmutableConflict);
                    }
                } else {
                    batch.put(key, raw);
                    changed = true;
                }
                wanted
                    .entry((receipt.fields().digest, receipt.fields().length))
                    .or_default()
                    .push(receipt);
            }
            // Only this locked invocation shares readback. Hold at most one
            // bounded object, rather than retaining every ciphertext in memory.
            let mut iterator = self.db.raw_iterator();
            iterator.seek(b"O\x01");
            while !wanted.is_empty()
                && iterator.valid()
                && iterator.key().is_some_and(|k| k.starts_with(b"O\x01"))
            {
                let object: Id = iterator.key().ok_or(Error::IntegrityFailure)?[34..66]
                    .try_into()
                    .map_err(|_| Error::IntegrityFailure)?;
                let (local, bytes) = self.association(&object)?;
                if let Some(receipts) =
                    wanted.remove(&(local.fields().digest, local.fields().length))
                {
                    for receipt in receipts {
                        receipt.verify_bytes(&bytes, &self.metrics)?;
                    }
                }
                iterator.next();
            }
            iterator.status().map_err(|_| Error::IntegrityFailure)?;
            if !wanted.is_empty() {
                return Err(Error::Denied);
            }
            if changed {
                self.migration_check_write()?;
                self.migration_write(batch)?;
            } else {
                self.barrier()?;
            }
            self.audit_inner()?;
            Ok(())
        })())
    }
    fn migration_drain_begin(
        &self,
        intent: &wire::MigrationIntent,
        binding: Id,
        plan: RowEnvelope,
    ) -> Result<bool> {
        let old = check(intent.old.identity())?;
        let id = check(intent.identity())?;
        if let Some(saved) = self.read(&mk(36, &old), 32)? {
            if saved != id || self.read(&mk(43, &id), 32)?.as_deref() != Some(binding.as_slice()) {
                return Err(Error::ImmutableConflict);
            }
        } else {
            let mut batch = WriteBatch::default();
            batch.put(mk(46, &id), plan.encode());
            batch.put(mk(36, &old), id);
            batch.put(mk(43, &id), binding);
            batch.put(mk(10, &id), check(intent.encode())?);
            self.migration_write(batch)?;
            self.migration_pause(5, id)?;
        }
        self.migration_has_unfinished_tickets()
    }
    fn migration_has_unfinished_tickets(&self) -> Result<bool> {
        let mut pending = false;
        let mut iterator = self.db.raw_iterator();
        iterator.seek(b"V\x01");
        while iterator.valid() && iterator.key().is_some_and(|key| key.starts_with(b"V\x01")) {
            let raw = iterator.value().ok_or(Error::IntegrityFailure)?;
            if raw.len() != admission::TICKET_LEN + 16 {
                return Err(Error::IntegrityFailure);
            }
            // No timeout or expiry unlocks a captured incomplete obligation.
            if raw[admission::TICKET_LEN..admission::TICKET_LEN + 8] == [0; 8] {
                pending = true;
            }
            iterator.next();
        }
        iterator.status().map_err(|_| Error::IntegrityFailure)?;
        Ok(pending)
    }
    pub(super) fn migration_allow_admitted_completion(
        &self,
        grant: Id,
        request: Id,
    ) -> Result<bool> {
        self.migration_allow_admitted_retry(grant, request, false)
    }
    pub(super) fn migration_allow_admitted_reservation(
        &self,
        grant: Id,
        request: Id,
    ) -> Result<bool> {
        self.migration_allow_admitted_retry(grant, request, true)
    }
    fn migration_allow_admitted_retry(
        &self,
        grant: Id,
        request: Id,
        reservation: bool,
    ) -> Result<bool> {
        let Some(config) = self.migration_config()? else {
            return Ok(false);
        };
        let current = match self.read(ACTIVE, 32)? {
            Some(id) => id.try_into().map_err(|_| Error::IntegrityFailure)?,
            None => check(check(wire::Arrangement::genesis(&config.enrollment))?.identity())?,
        };
        let drain = self.read(&mk(36, &current), 32)?;
        if self.read(&mk(14, &current), 32)?.is_some() || drain.is_none() {
            return Ok(false);
        }
        if reservation {
            // A departing own-view cut is keyed by the intent stored in DRAIN,
            // not by the current arrangement. Preserve its op1 Stale boundary
            // without changing existing op2 completed-receipt retrieval.
            let intent: Id = drain
                .ok_or(Error::IntegrityFailure)?
                .try_into()
                .map_err(|_| Error::IntegrityFailure)?;
            if self.read(&mk(37, &intent), MAX_PACKAGE)?.is_some() {
                return Ok(false);
            }
        }
        // New reservations cannot cross DRAIN. An existing exact V ticket was
        // necessarily admitted before the barrier under the same Store mutex.
        Ok(self
            .read(
                &super::key(b'V', &[&grant, &request]),
                admission::TICKET_LEN + 16,
            )?
            .is_some())
    }
}

#[cfg(test)]
#[path = "migration_retain_tests.rs"]
mod retain_tests;

#[cfg(test)]
#[path = "s30_capacity_census.rs"]
mod s30_capacity_census;

impl Store {
    fn migration_eligible(
        &self,
        intent: &wire::MigrationIntent,
        counts: wire::Counts,
        proof: &wire::AnchorProof,
    ) -> Result<()> {
        self.migration_eligible_at(intent, counts, proof, self.clock.seconds()?)
    }
    fn migration_eligible_at(
        &self,
        intent: &wire::MigrationIntent,
        counts: wire::Counts,
        proof: &wire::AnchorProof,
        now: u64,
    ) -> Result<()> {
        let mut trust = pndr_directory::DirectoryTrust::new(
            proof.enrollment.network,
            proof.enrollment.directory_key,
        )
        .map_err(|_| Error::Denied)?;
        let directory = trust
            .verify(&proof.directory, now)
            .map_err(|_| Error::Denied)?;
        // The directory advertises separate row-class capacities. S28 retains
        // its original class selection requirements rather than treating the
        // aggregate inventory (payloads and opaque copies of other classes) as
        // each class demand. The target separately admits and signs COMPLETE
        // counts against its namespace profile/funding before FREEZE/DRAIN.
        // Legacy class demands retain their original interpretation.
        let directory_records = if self.config.capacity == publication::wire::Capacity::S28LocalV1 {
            counts.records.min(FINITE_IMPORT_RECORDS).max(1)
        } else {
            counts.records.max(1)
        };
        let requirement = pndr_directory::Requirements {
            objects: counts
                .objects
                .checked_add(counts.completion_objects)
                .ok_or(Error::Invalid)?
                .max(1),
            bytes: counts
                .bytes
                .checked_add(counts.completion_bytes)
                .ok_or(Error::Invalid)?
                .max(1),
            object_bytes: (self.config.capacity.max_object() as u64).min(
                counts
                    .bytes
                    .checked_add(counts.completion_bytes)
                    .ok_or(Error::Invalid)?
                    .max(1),
            ),
            catalog_records: directory_records,
            control_records: directory_records,
            migration_records: directory_records,
            completion_objects: counts.completion_objects.max(1),
            completion_bytes: counts.completion_bytes.max(1),
            retention_seconds: intent.retention_until.checked_sub(now).ok_or(Error::Busy)?,
        };
        let a = &proof.enrollment.domains[intent.new.slots[0] as usize].service;
        let b = &proof.enrollment.domains[intent.new.slots[1] as usize].service;
        directory
            .qualifying_pair(a, b, now, &requirement)
            .map_err(|error| match error {
                pndr_directory::Error::Capacity | pndr_directory::Error::Terms => Error::Busy,
                _ => Error::Denied,
            })?;
        Ok(())
    }
}

#[cfg(any(test, feature = "s12h-coordinator"))]
struct MigrationPause {
    root: std::path::PathBuf,
    endpoint: std::path::PathBuf,
    stage: u8,
    intent: Id,
    reached: bool,
}
#[cfg(any(test, feature = "s12h-coordinator"))]
static MIGRATION_PAUSE: std::sync::Mutex<Option<MigrationPause>> = std::sync::Mutex::new(None);
#[cfg(any(test, feature = "s12h-coordinator"))]
pub fn configure_migration_pause(
    root: std::path::PathBuf,
    endpoint: std::path::PathBuf,
    stage: u8,
    intent: Id,
) -> Result<()> {
    if !root.starts_with(super::super::laboratory::PRIVATE_S13)
        || !endpoint.starts_with(super::super::laboratory::PRIVATE_S13)
        || endpoint.as_os_str().len() > 100
        || !(1..=7).contains(&stage)
        || intent == ZERO
    {
        return Err(Error::Denied);
    }
    super::super::private_root(&root)?;
    super::super::private_root(endpoint.parent().ok_or(Error::Denied)?)?;
    let mut pause = MIGRATION_PAUSE
        .lock()
        .map_err(|_| Error::StorageUnavailable)?;
    if pause.as_ref().is_some_and(|previous| !previous.reached) {
        return Err(Error::ImmutableConflict);
    }
    *pause = Some(MigrationPause {
        root,
        endpoint,
        stage,
        intent,
        reached: false,
    });
    Ok(())
}
impl Store {
    fn migration_pause(&self, stage: u8, intent: Id) -> Result<()> {
        #[cfg(any(test, feature = "s12h-coordinator"))]
        {
            use std::io::{Read, Write};
            use std::os::unix::net::UnixStream;
            use std::time::{Duration, Instant};
            let endpoint = {
                let mut configured = MIGRATION_PAUSE
                    .lock()
                    .map_err(|_| Error::StorageUnavailable)?;
                match configured.as_mut() {
                    Some(pause)
                        if pause.root == self.root
                            && pause.stage == stage
                            && pause.intent == intent
                            && !pause.reached =>
                    {
                        pause.reached = true;
                        Some(pause.endpoint.clone())
                    }
                    _ => None,
                }
            };
            if let Some(endpoint) = endpoint {
                let deadline = Instant::now() + Duration::from_secs(15);
                let mut stream =
                    UnixStream::connect(endpoint).map_err(|_| Error::StorageUnavailable)?;
                if !super::super::peer_allowed(&stream) {
                    return Err(Error::Denied);
                }
                stream
                    .set_write_timeout(Some(deadline.saturating_duration_since(Instant::now())))
                    .map_err(|_| Error::StorageUnavailable)?;
                let mut event = b"PNDRS13PAUSE\x01".to_vec();
                event.push(stage);
                event.extend(intent);
                stream
                    .write_all(&event)
                    .map_err(|_| Error::StorageUnavailable)?;
                stream
                    .set_read_timeout(Some(deadline.saturating_duration_since(Instant::now())))
                    .map_err(|_| Error::StorageUnavailable)?;
                let mut release = [255];
                stream.read_exact(&mut release).map_err(|_| Error::Busy)?;
                if release != [0] {
                    return Err(Error::Denied);
                }
            }
        }
        #[cfg(not(any(test, feature = "s12h-coordinator")))]
        let _ = (stage, intent);
        Ok(())
    }
}

pub const DRAIN: u8 = 14;
pub const AUDIT: u8 = 15;
pub const RETIREMENT_COPY: u8 = 16;
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Audit13 {
    pub arrangement: Id,
    pub migration_spent: u64,
    pub hold_objects: u64,
    pub hold_bytes: u64,
    pub objects: u64,
    pub bytes: u64,
    pub metadata_records: u64,
    pub metadata_bytes: u64,
    pub funded: [u64; 16],
}
impl Audit13 {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = b"PNDRM13B\x01".to_vec();
        out.extend(self.arrangement);
        for number in [
            self.migration_spent,
            self.hold_objects,
            self.hold_bytes,
            self.objects,
            self.bytes,
            self.metadata_records,
            self.metadata_bytes,
        ]
        .into_iter()
        .chain(self.funded)
        {
            out.extend(number.to_be_bytes());
        }
        out
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(raw);
        if reader.take(9)? != b"PNDRM13B\x01" {
            return Err(Error::Invalid);
        }
        let arrangement = reader.id()?;
        let migration_spent = reader.u64()?;
        let hold_objects = reader.u64()?;
        let hold_bytes = reader.u64()?;
        let objects = reader.u64()?;
        let bytes = reader.u64()?;
        let metadata_records = reader.u64()?;
        let metadata_bytes = reader.u64()?;
        let mut funded = [0; 16];
        for number in &mut funded {
            *number = reader.u64()?;
        }
        reader.end()?;
        Ok(Self {
            arrangement,
            migration_spent,
            hold_objects,
            hold_bytes,
            objects,
            bytes,
            metadata_records,
            metadata_bytes,
            funded,
        })
    }
}
#[derive(Clone)]
pub struct RetirementView {
    pub intent: wire::MigrationIntent,
    pub inventory: wire::Inventory,
    pub frozen: wire::Record,
    pub anchor_proof: wire::AnchorProof,
}
impl RetirementView {
    pub fn identity(&self) -> Id {
        self.frozen.identity()
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = b"PNDRM13V\x01".to_vec();
        for raw in [
            check(self.intent.encode())?,
            check(
                self.inventory
                    .encode_for_capacity(self.anchor_proof.enrollment.capacity),
            )?,
            self.frozen.bytes().to_vec(),
            check(self.anchor_proof.encode())?,
        ] {
            blob(&mut out, &raw)?;
        }
        Ok(out)
    }
    pub fn parse(raw: &[u8], enrollment: &wire::Enrollment) -> Result<Self> {
        let mut reader = Reader::new(raw);
        if reader.take(9)? != b"PNDRM13V\x01" {
            return Err(Error::Invalid);
        }
        let intent = check(wire::MigrationIntent::parse(reader.blob(4096)?))?;
        let inventory = check(wire::Inventory::parse_for_capacity(
            reader.blob(wire::MAX_WIRE_BYTES)?,
            enrollment.capacity,
        ))?;
        let frozen = check(wire::Record::parse(reader.blob(451)?, enrollment))?;
        let anchor_proof = check(wire::AnchorProof::parse(
            reader.blob(wire::MAX_PROOF_BYTES)?,
        ))?;
        reader.end()?;
        let view = Self {
            intent,
            inventory,
            frozen,
            anchor_proof,
        };
        view.validate(enrollment)?;
        Ok(view)
    }
    fn validate(&self, enrollment: &wire::Enrollment) -> Result<()> {
        check(self.intent.verify(enrollment))?;
        check(self.inventory.verify(enrollment))?;
        let f = self.frozen.fields();
        let slot = self.inventory.source;
        if f.kind != wire::FROZEN
            || f.actor != slot
            || !self.intent.old.slots.contains(&slot)
            || self.intent.new.slots.contains(&slot)
            || f.enrollment != check(enrollment.identity())?
            || f.intent != check(self.intent.identity())?
            || f.old != check(self.intent.old.identity())?
            || f.new != check(self.intent.new.identity())?
            || f.inventory != check(self.inventory.commitment_for_capacity(enrollment.capacity))?
            || f.counts != check(self.inventory.counts_for_capacity(enrollment.capacity))?
            || f.reservation != ZERO
            || f.freeze != ZERO
            || f.ready != ZERO
            || f.selection != ZERO
            || f.mappings != ZERO
            || f.retention_until != self.intent.retention_until
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
}
impl Store {
    pub fn migration_accounting(&self, cap: &Capability13) -> Result<Audit13> {
        self.authorize13(cap, false)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            let counts = self.audit_inner()?;
            let (hold_objects, hold_bytes) = self.migration_remaining_hold()?;
            let arrangement = self
                .read(ACTIVE, 32)?
                .map(|raw| raw.try_into().map_err(|_| Error::IntegrityFailure))
                .transpose()?
                .unwrap_or(ZERO);
            let mut metadata_records = 0;
            let mut metadata_bytes = 0;
            let mut iterator = self.db.raw_iterator();
            iterator.seek(b"m\x01");
            while iterator.valid() && iterator.key().is_some_and(|key| key.starts_with(b"m\x01")) {
                metadata_records += 1;
                let key = iterator.key().ok_or(Error::IntegrityFailure)?;
                if !matches!(key[2], 15 | 26) {
                    metadata_bytes +=
                        (key.len() + iterator.value().ok_or(Error::IntegrityFailure)?.len()) as u64;
                }
                iterator.next();
            }
            iterator.status().map_err(|_| Error::IntegrityFailure)?;
            let raw = self.required(admission::ACCOUNTING, 128)?;
            let mut funded = [0; 16];
            for (index, bytes) in raw.chunks_exact(8).enumerate() {
                funded[index] =
                    u64::from_be_bytes(bytes.try_into().map_err(|_| Error::IntegrityFailure)?);
            }
            self.barrier()?;
            Ok(Audit13 {
                arrangement,
                migration_spent: self.migration_spent()?,
                hold_objects,
                hold_bytes,
                objects: counts.objects as u64,
                bytes: counts.bytes,
                metadata_records,
                metadata_bytes,
                funded,
            })
        })())
    }
    pub fn migration_drain_departing(
        &self,
        cap: &Capability13,
        intent: &wire::MigrationIntent,
        proof: &wire::AnchorProof,
    ) -> Result<RetirementView> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            check(intent.verify(&config.enrollment))?;
            let id = check(intent.identity())?;
            if let Some(raw) = self.read(&mk(37, &id), MAX_PACKAGE)? {
                let view = RetirementView::parse(&raw, &config.enrollment)?;
                if check(view.anchor_proof.encode())? != check(proof.encode())? {
                    return Err(Error::ImmutableConflict);
                }
                self.barrier()?;
                return Ok(view);
            }
            if !intent.old.slots.contains(&config.slot) || intent.new.slots.contains(&config.slot) {
                return Err(Error::Denied);
            }
            let anchor = self.migration_anchor(proof, &config)?;
            let (head, generation, session, _) = self.publication_migration_binding()?;
            if anchor.arrangement_identity() != check(intent.old.identity())?
                || head != anchor.native_head()
                || generation != anchor.writer_generation()
                || session != anchor.session()
            {
                return Err(Error::Denied);
            }
            let drained = self
                .read(&mk(36, &check(intent.old.identity())?), 32)?
                .is_some();
            let plan = if drained {
                self.migration_row_plan(id, 3, 1)?
            } else {
                let (preflight, _) = self.migration_inventory(&config, &anchor, (intent, DRAIN))?;
                self.migration_eligible(
                    intent,
                    check(preflight.counts_for_capacity(self.config.capacity))?,
                    proof,
                )?;
                let pending = check(preflight.counts_for_capacity(self.config.capacity))?;
                let future = pending
                    .records
                    .checked_add(4)
                    .and_then(|n| n.checked_add(4 * pending.completion_objects))
                    .ok_or(Error::Busy)?;
                self.migration_preflight_service(0, 0, intent.retention_until, 0)?;
                self.migration_row_plan(
                    id,
                    3,
                    future.checked_add(ROW_PHASE_CONTROL).ok_or(Error::Busy)?,
                )?
            };
            if self.migration_drain_begin(intent, wire::digest(&check(proof.encode())?), plan)? {
                return Err(Error::Busy);
            }
            let (inventory, payloads) =
                self.migration_inventory(&config, &anchor, (intent, DRAIN))?;
            let fields = record_fields(
                intent,
                wire::FROZEN,
                config.slot,
                check(inventory.commitment_for_capacity(self.config.capacity))?,
                check(inventory.counts_for_capacity(self.config.capacity))?,
            )?;
            let frozen = self.migration_sign_target(DRAIN, id, fields, &config)?;
            let view = RetirementView {
                intent: intent.clone(),
                inventory,
                frozen,
                anchor_proof: proof.clone(),
            };
            let mut batch = WriteBatch::default();
            batch.put(mk(37, &id), view.encode()?);
            for (key, raw) in payloads {
                batch.put(mk(15, &object_key(&id, &key)), raw);
            }
            self.migration_write(batch)?;
            self.audit_inner()?;
            Ok(view)
        })())
    }
    fn migration_retirement_copy_begin(
        &self,
        view: &RetirementView,
        proof: &wire::AnchorProof,
    ) -> Result<Id> {
        let config = self.migration_config()?.ok_or(Error::Denied)?;
        view.validate(&config.enrollment)?;
        let anchor = self.migration_anchor(proof, &config)?;
        check(anchor.activation_state())?;
        if !view.intent.new.slots.contains(&config.slot)
            || !anchor.contains_arrangement(
                check(view.intent.new.identity())?,
                view.intent.new.generation,
            )
        {
            return Err(Error::Denied);
        }
        let old = self.migration_historical_anchor(&view.anchor_proof, &config)?;
        if old.arrangement_identity() != check(view.intent.old.identity())?
            || !view
                .inventory
                .items
                .contains(&check(old.freeze_anchor().inventory_entry())?)
        {
            return Err(Error::Denied);
        }
        if !proof.epochs.iter().any(|epoch| {
            epoch
                .transition
                .as_ref()
                .is_some_and(|t| t.intent == view.intent)
        }) {
            return Err(Error::Denied);
        }
        let id = view.identity();
        let mut retained = self.db.raw_iterator();
        retained.seek(b"m\x01\x26");
        while retained.valid()
            && retained
                .key()
                .is_some_and(|key| key.starts_with(b"m\x01\x26"))
        {
            let mut old = Reader::new(retained.value().ok_or(Error::IntegrityFailure)?);
            let prior = RetirementView::parse(old.blob(MAX_PACKAGE)?, &config.enrollment)?;
            if prior.intent == view.intent && prior.identity() != id {
                return Err(Error::ImmutableConflict);
            }
            retained.next();
        }
        retained.status().map_err(|_| Error::IntegrityFailure)?;
        let mut raw = Vec::new();
        blob(&mut raw, &view.encode()?)?;
        blob(&mut raw, &check(proof.encode())?)?;
        if let Some(saved) = self.read(&mk(38, &id), 2 * MAX_PACKAGE)? {
            return if saved == raw {
                self.barrier()?;
                Ok(id)
            } else {
                Err(Error::ImmutableConflict)
            };
        }
        self.check_host_admission_disk()?;
        let mut missing = (0u64, 0u64);
        for item in view
            .inventory
            .items
            .iter()
            .filter(|item| item.kind == wire::OBJECT)
        {
            match self.migration_find_ciphertext(item.digest, item.length) {
                Ok(_) => {}
                Err(Error::Busy) => {
                    missing.0 = missing.0.checked_add(1).ok_or(Error::Busy)?;
                    missing.1 = missing.1.checked_add(item.length).ok_or(Error::Busy)?;
                }
                Err(error) => return Err(error),
            }
        }
        let counts = self.counts(T)?;
        let pending_allocation = self.migration_pending_allocation()?;
        let completion_objects = self.fc()?.policy.completion_objects;
        let completion_bytes = self.fc()?.policy.completion_bytes;
        let holds = self.migration_remaining_hold()?;
        if u64::from(counts.objects)
            .checked_add(holds.0)
            .and_then(|n| n.checked_add(pending_allocation.0))
            .and_then(|n| n.checked_add(missing.0))
            .is_none_or(|n| n > u64::from(self.config.limits.objects) - completion_objects)
            || counts
                .bytes
                .checked_add(holds.1)
                .and_then(|n| n.checked_add(pending_allocation.1))
                .and_then(|n| n.checked_add(missing.1))
                .is_none_or(|n| n > self.config.limits.bytes - completion_bytes)
        {
            return Err(Error::Busy);
        }
        let now = self.clock.seconds()?;
        if now >= view.intent.retention_until {
            return Err(Error::Busy);
        }
        let units = 1
            + (raw.len() as u64).div_ceil(1024)
            + check(view.inventory.counts_for_capacity(self.config.capacity))?
                .metadata_bytes
                .div_ceil(1024);
        let charge = admission::cost(units, now, view.intent.retention_until)?;
        self.migration_preflight_service(
            missing.0,
            missing.1,
            view.intent.retention_until,
            charge,
        )?;
        let incoming = check(view.inventory.counts_for_capacity(self.config.capacity))?;
        let growth = incoming
            .records
            .checked_add(incoming.objects)
            .and_then(|n| n.checked_add(ROW_PHASE_CONTROL))
            .ok_or(Error::Busy)?;
        let plan = self.migration_row_plan(id, 4, growth)?;
        let mut batch = WriteBatch::default();
        batch.put(mk(46, &id), plan.encode());
        batch.put(mk(38, &id), raw);
        let mut hold = missing.0.to_be_bytes().to_vec();
        hold.extend(missing.1.to_be_bytes());
        batch.put(mk(40, &id), hold);
        self.migration_charge(&mut batch, charge)?;
        self.migration_write(batch)?;
        Ok(id)
    }
    fn migration_retirement_copy_view(
        &self,
        id: Id,
    ) -> Result<(RetirementView, wire::AnchorProof)> {
        let config = self.migration_config()?.ok_or(Error::Denied)?;
        let raw = self.required(&mk(38, &id), 2 * MAX_PACKAGE)?;
        let mut reader = Reader::new(&raw);
        let view = RetirementView::parse(reader.blob(MAX_PACKAGE)?, &config.enrollment)?;
        let proof = check(wire::AnchorProof::parse(
            reader.blob(wire::MAX_PROOF_BYTES)?,
        ))?;
        reader.end()?;
        if view.identity() != id {
            return Err(Error::IntegrityFailure);
        }
        Ok((view, proof))
    }
    fn migration_find_ciphertext(&self, digest: Id, length: u64) -> Result<Receipt> {
        let mut iterator = self.db.raw_iterator();
        iterator.seek(b"O\x01");
        while iterator.valid() && iterator.key().is_some_and(|key| key.starts_with(b"O\x01")) {
            let object: Id = iterator.key().ok_or(Error::IntegrityFailure)?[34..66]
                .try_into()
                .map_err(|_| Error::IntegrityFailure)?;
            let (receipt, bytes) = self.association(&object)?;
            if receipt.fields().digest == digest && bytes.len() as u64 == length {
                return Ok(receipt);
            }
            iterator.next();
        }
        iterator.status().map_err(|_| Error::IntegrityFailure)?;
        Err(Error::Busy)
    }
    fn migration_retirement_copy_item(&self, id: Id, index: u64, raw: &[u8]) -> Result<()> {
        let (view, _) = self.migration_retirement_copy_view(id)?;
        let item = view
            .inventory
            .items
            .get(index as usize)
            .ok_or(Error::Invalid)?;
        if raw.len() as u64 != item.length || hash(raw, &self.metrics) != item.digest {
            return Err(Error::ImmutableConflict);
        }
        if item.kind == wire::OBJECT {
            let receipt = match self.migration_find_ciphertext(item.digest, item.length) {
                Ok(receipt) => receipt,
                Err(Error::Busy) => {
                    let config = self.migration_config()?.ok_or(Error::Denied)?;
                    let slot = view.inventory.source as usize;
                    let pin = Pin::new(
                        config.enrollment.network,
                        config.enrollment.domains[slot].key,
                        &self.metrics,
                    )?;
                    let source = Receipt::verify(
                        &item.association,
                        &pin,
                        &config.enrollment.namespaces[slot],
                        &item.key,
                        &self.metrics,
                    )?;
                    let receipt = self.migration_materialize(
                        id,
                        &source,
                        raw,
                        mk(41, &object_key(&id, &item.key)),
                        view.intent.retention_until,
                    )?;
                    self.migration_protect(id, view.intent.retention_until, false)?;
                    receipt
                }
                Err(error) => return Err(error),
            };
            let (_, bytes) = self.association(&receipt.fields().object)?;
            if bytes != raw {
                return Err(Error::IntegrityFailure);
            }
        } else {
            let key = mk(
                25,
                &object_key(&id, &object_key(&[item.kind; 32], &item.key)),
            );
            if let Some(saved) = self.read(&key, MAX_METADATA)? {
                return if saved == raw {
                    self.barrier()
                } else {
                    Err(Error::ImmutableConflict)
                };
            }
            let mut batch = WriteBatch::default();
            batch.put(key, raw);
            self.migration_write(batch)?;
        }
        Ok(())
    }
    fn migration_retirement_copy_discover(&self, index: u8) -> Result<Vec<u8>> {
        if index > 2 {
            return Err(Error::Invalid);
        }
        let config = self.migration_config()?.ok_or(Error::Denied)?;
        let mut rows = self.db.raw_iterator();
        rows.seek(b"m\x01\x27");
        let mut ordinal = 0u8;
        let mut selected = None;
        while rows.valid() && rows.key().is_some_and(|key| key.starts_with(b"m\x01\x27")) {
            if ordinal >= 2 {
                return Err(Error::IntegrityFailure);
            }
            if ordinal == index {
                let id: Id = rows.key().ok_or(Error::IntegrityFailure)?[3..]
                    .try_into()
                    .map_err(|_| Error::IntegrityFailure)?;
                let (view, proof) = self.migration_retirement_copy_view(id)?;
                // The iterator proves READY already exists under Store.write.
                // Its exact-retry branch only rechecks retained payloads,
                // metadata, coverage and protection; it cannot sign/debit/write.
                let (record, translation) = self.migration_retirement_copy_ready(id)?;
                let copy = RetirementCopy {
                    view,
                    proof,
                    record,
                    translation,
                };
                copy.verify(&config.enrollment, config.slot, &self.metrics)?;
                let mut out = vec![1];
                out.extend(copy.encode()?);
                if out.len() > MAX_BODY {
                    return Err(Error::Busy);
                }
                selected = Some(out);
            }
            ordinal += 1;
            rows.next();
        }
        rows.status().map_err(|_| Error::IntegrityFailure)?;
        self.barrier()?;
        Ok(selected.unwrap_or_else(|| vec![0]))
    }
    fn migration_retirement_copy_metadata(&self, id: Id, index: u64) -> Result<Vec<u8>> {
        let config = self.migration_config()?.ok_or(Error::Denied)?;
        // Discovery never exposes a prepared/incomplete copy as a completed
        // dependency closure, nor accepts an arbitrary caller's object name.
        let record = check(wire::Record::parse(
            &self.read(&mk(39, &id), 512)?.ok_or(Error::Denied)?,
            &config.enrollment,
        ))?;
        let (view, proof) = self.migration_retirement_copy_view(id)?;
        let translation = check(wire::Translation::parse(
            &self.required(&mk(29, &id), wire::MAX_WIRE_BYTES)?,
        ))?;
        let copy = RetirementCopy {
            view,
            proof,
            record,
            translation,
        };
        copy.verify(&config.enrollment, config.slot, &self.metrics)?;
        let index = usize::try_from(index).map_err(|_| Error::Invalid)?;
        let item = copy.view.inventory.items.get(index).ok_or(Error::Invalid)?;
        if item.kind == wire::OBJECT {
            return Err(Error::Denied);
        }
        let raw = self.required(
            &mk(
                25,
                &object_key(&id, &object_key(&[item.kind; 32], &item.key)),
            ),
            MAX_METADATA,
        )?;
        copy.verify_metadata(index, &raw, &self.metrics)?;
        self.barrier()?;
        Ok(raw)
    }
    fn migration_retirement_copy_ready(&self, id: Id) -> Result<(wire::Record, wire::Translation)> {
        let config = self.migration_config()?.ok_or(Error::Denied)?;
        let (view, proof) = self.migration_retirement_copy_view(id)?;
        let saved_record = self.read(&mk(39, &id), 512)?;
        let saved_translation = if saved_record.is_some() {
            Some(check(wire::Translation::parse(
                &self.required(&mk(29, &id), wire::MAX_WIRE_BYTES)?,
            ))?)
        } else {
            None
        };
        let mut mappings = Vec::new();
        let mut objects = BTreeSet::new();
        for item in &view.inventory.items {
            if item.kind == wire::OBJECT || item.kind == wire::ASSOCIATION {
                let source = &item.association;
                let digest: Id = source[206..238]
                    .try_into()
                    .map_err(|_| Error::IntegrityFailure)?;
                let length = u32::from_be_bytes(
                    source[202..206]
                        .try_into()
                        .map_err(|_| Error::IntegrityFailure)?,
                ) as u64;
                let source_slot = config
                    .enrollment
                    .domains
                    .iter()
                    .position(|d| source[42..74] == d.service)
                    .ok_or(Error::Denied)? as u8;
                let receipt = if let Some(saved) = &saved_translation {
                    let mapping = saved
                        .entries
                        .iter()
                        .find(|entry| entry.source == *source)
                        .ok_or(Error::IntegrityFailure)?;
                    let object: Id = mapping
                        .destination
                        .get(170..202)
                        .ok_or(Error::IntegrityFailure)?
                        .try_into()
                        .map_err(|_| Error::IntegrityFailure)?;
                    let (receipt, bytes) = self.association(&object)?;
                    if receipt.bytes() != mapping.destination
                        || receipt.fields().digest != digest
                        || bytes.len() as u64 != length
                    {
                        return Err(Error::IntegrityFailure);
                    }
                    receipt
                } else if source_slot == config.slot {
                    let object: Id = source[170..202].try_into().map_err(|_| Error::Denied)?;
                    let (receipt, bytes) = self.association(&object)?;
                    if receipt.bytes() != source.as_slice()
                        || bytes.len() as u64 != length
                        || hash(&bytes, &self.metrics) != digest
                    {
                        return Err(Error::Denied);
                    }
                    receipt
                } else {
                    self.migration_find_ciphertext(digest, length)?
                };
                objects.insert(receipt.fields().object);
                mappings.push(wire::Mapping {
                    source_slot,
                    source: source.clone(),
                    target_slot: config.slot,
                    destination: receipt.bytes().to_vec(),
                });
            }
            if item.kind != wire::OBJECT {
                let raw = self
                    .read(
                        &mk(
                            25,
                            &object_key(&id, &object_key(&[item.kind; 32], &item.key)),
                        ),
                        MAX_METADATA,
                    )?
                    .ok_or(Error::Busy)?;
                if raw.len() as u64 != item.length || hash(&raw, &self.metrics) != item.digest {
                    return Err(Error::IntegrityFailure);
                }
            }
        }
        if saved_record.is_none() {
            self.migration_protect(id, view.intent.retention_until, true)?;
        }
        self.migration_import_protected(&objects, view.intent.retention_until)?;
        mappings.sort_by(|a, b| a.source.cmp(&b.source));
        let translation = wire::Translation { entries: mappings };
        let mapping = check(translation.identity())?;
        let transition = proof
            .epochs
            .iter()
            .filter_map(|epoch| epoch.transition.as_ref())
            .find(|t| t.intent == view.intent)
            .ok_or(Error::Denied)?;
        let selection = check(wire::Record::parse(
            &transition.records[3],
            &config.enrollment,
        ))?;
        let mut fields = record_fields(
            &view.intent,
            wire::READY,
            config.slot,
            check(view.inventory.commitment_for_capacity(self.config.capacity))?,
            check(view.inventory.counts_for_capacity(self.config.capacity))?,
        )?;
        fields.freeze = view.frozen.identity();
        fields.selection = selection.identity();
        fields.mappings = mapping;
        if let Some(saved) = saved_record {
            let record = check(wire::Record::parse(&saved, &config.enrollment))?;
            if record.fields() != &fields {
                return Err(Error::ImmutableConflict);
            }
            self.barrier()?;
            return Ok((record, translation));
        }
        let record = self.migration_sign_target(RETIREMENT_COPY, id, fields, &config)?;
        if let Some(saved) = self.read(&mk(39, &id), 512)? {
            if saved != record.bytes() {
                return Err(Error::ImmutableConflict);
            }
            self.barrier()?;
            return Ok((record, translation));
        }
        let mut batch = WriteBatch::default();
        batch.put(mk(39, &id), record.bytes());
        batch.put(mk(29, &id), check(translation.encode())?);
        self.migration_finish_rows(&mut batch, id, 4)?;
        self.migration_write(batch)?;
        Ok((record, translation))
    }
}

/// A read-only discovery answer for one complete departing-copy promise.
/// Its view authenticates the full note/key/catalog/control inventory; mappings
/// only translate receipts and never grant decryption or spending authority.
#[derive(Clone)]
pub struct RetirementCopy {
    pub view: RetirementView,
    pub proof: wire::AnchorProof,
    pub record: wire::Record,
    pub translation: wire::Translation,
}
impl RetirementCopy {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        blob(&mut out, &self.view.encode()?)?;
        blob(&mut out, &check(self.proof.encode())?)?;
        blob(&mut out, self.record.bytes())?;
        blob(&mut out, &check(self.translation.encode())?)?;
        Ok(out)
    }
    pub fn parse(
        raw: &[u8],
        enrollment: &wire::Enrollment,
        slot: u8,
        metrics: &Metrics,
    ) -> Result<Self> {
        let mut reader = Reader::new(raw);
        let copy = Self {
            view: RetirementView::parse(reader.blob(MAX_PACKAGE)?, enrollment)?,
            proof: check(wire::AnchorProof::parse(
                reader.blob(wire::MAX_PROOF_BYTES)?,
            ))?,
            record: check(wire::Record::parse(reader.blob(512)?, enrollment))?,
            translation: check(wire::Translation::parse(reader.blob(wire::MAX_WIRE_BYTES)?))?,
        };
        reader.end()?;
        copy.verify(enrollment, slot, metrics)?;
        Ok(copy)
    }
    /// Validate an exact source dependency as immutable DATA. These original
    /// provider controls are retained for recovery, never installed as target
    /// permissions, quota counters, publication decisions or signing authority.
    pub fn verify_metadata(&self, index: usize, raw: &[u8], metrics: &Metrics) -> Result<()> {
        let item = self.view.inventory.items.get(index).ok_or(Error::Invalid)?;
        if item.kind == wire::OBJECT
            || raw.len() as u64 != item.length
            || hash(raw, metrics) != item.digest
        {
            return Err(Error::Denied);
        }
        if item.kind == wire::ASSOCIATION {
            return if raw == item.association {
                Ok(())
            } else {
                Err(Error::Denied)
            };
        }
        if item.kind == wire::CONTROL && item.key == wire::FreezeAnchor::inventory_key() {
            let anchor = check(wire::FreezeAnchor::parse(raw))?;
            return if check(anchor.inventory_entry())? == *item {
                Ok(())
            } else {
                Err(Error::Denied)
            };
        }
        let mut reader = Reader::new(raw);
        let key = reader.blob(100)?;
        reader.blob(MAX_METADATA)?;
        reader.end()?;
        let kind = match key.first() {
            Some(b'C' | b'H') => wire::CATALOG,
            Some(b'P' | b'E' | b'M') => wire::PROTECTION,
            Some(b'V') => wire::PENDING,
            Some(b'e' | b'j') => wire::MANIFEST,
            Some(b'x' | b'y' | b't' | b'i' | b'v' | b'w' | b'h') => wire::PUBLICATION,
            Some(b'm') => wire::MIGRATION,
            Some(b'I' | b'R' | b'Q' | b'U' | b'L' | b'T' | b'A' | b'D' | b'Z' | b'K') => {
                wire::CONTROL
            }
            _ => return Err(Error::Denied),
        };
        if kind != item.kind || wire::digest(key) != item.key {
            return Err(Error::Denied);
        }
        Ok(())
    }
    pub fn verify(&self, enrollment: &wire::Enrollment, slot: u8, metrics: &Metrics) -> Result<()> {
        self.view.validate(enrollment)?;
        // Authentication of immutable historical DATA; the consumer separately
        // checks these edges against its independently selected current proof.
        let historical = |proof: &wire::AnchorProof| -> Result<wire::NativeAnchor> {
            let body = proof
                .directory
                .get(..proof.directory.len().checked_sub(64).ok_or(Error::Denied)?)
                .ok_or(Error::Denied)?;
            let roster = pndr_directory::Roster::parse(body).map_err(|_| Error::Denied)?;
            let mut trust =
                pndr_directory::DirectoryTrust::new(enrollment.network, enrollment.directory_key)
                    .map_err(|_| Error::Denied)?;
            check(proof.verify(enrollment, &mut trust, roster.not_before))
        };
        let old = historical(&self.view.anchor_proof)?;
        let selected = historical(&self.proof)?;
        check(selected.activation_state())?;
        if old.arrangement_identity() != check(self.view.intent.old.identity())?
            || selected.arrangement_identity() != check(self.view.intent.new.identity())?
            || selected.arrangement_generation() != self.view.intent.new.generation
            || !self
                .view
                .inventory
                .items
                .contains(&check(old.freeze_anchor().inventory_entry())?)
        {
            return Err(Error::Denied);
        }
        verify_retirement_copy(
            enrollment,
            &self.view,
            &self.proof,
            &self.record,
            &self.translation,
            slot,
            metrics,
        )
    }
}
fn verify_retirement_copy(
    enrollment: &wire::Enrollment,
    view: &RetirementView,
    proof: &wire::AnchorProof,
    record: &wire::Record,
    mapping: &wire::Translation,
    slot: u8,
    metrics: &Metrics,
) -> Result<()> {
    if !view.intent.new.slots.contains(&slot) {
        return Err(Error::Denied);
    }
    let intent = check(view.intent.identity())?;
    let transition = proof
        .epochs
        .iter()
        .filter_map(|epoch| epoch.transition.as_ref())
        .find(|t| t.intent == view.intent)
        .ok_or(Error::Denied)?;
    let selection = check(wire::Record::parse(&transition.records[3], enrollment))?;
    let record = check(wire::Record::parse(record.bytes(), enrollment))?;
    let f = record.fields();
    if f.kind != wire::READY
        || f.actor != slot
        || f.intent != intent
        || f.old != check(view.intent.old.identity())?
        || f.new != check(view.intent.new.identity())?
        || f.inventory != check(view.inventory.commitment_for_capacity(enrollment.capacity))?
        || f.counts != check(view.inventory.counts_for_capacity(enrollment.capacity))?
        || f.freeze != view.frozen.identity()
        || f.selection != selection.identity()
        || f.mappings != check(mapping.identity())?
        || f.retention_until < view.intent.retention_until
    {
        return Err(Error::Denied);
    }
    let required = view
        .inventory
        .items
        .iter()
        .filter(|item| item.kind == wire::OBJECT || item.kind == wire::ASSOCIATION)
        .collect::<Vec<_>>();
    if mapping.entries.len() != required.len() {
        return Err(Error::Denied);
    }
    let mut used = BTreeSet::new();
    for map in &mapping.entries {
        if map.target_slot != slot
            || map.source_slot > 3
            || !required.iter().any(|entry| entry.association == map.source)
            || !used.insert(map.source.clone())
        {
            return Err(Error::Denied);
        }
        let sourcepin = Pin::new(
            enrollment.network,
            enrollment.domains[map.source_slot as usize].key,
            metrics,
        )?;
        let source = Receipt::verify(
            &map.source,
            &sourcepin,
            &enrollment.namespaces[map.source_slot as usize],
            &map.source[170..202]
                .try_into()
                .map_err(|_| Error::Invalid)?,
            metrics,
        )?;
        let targetpin = Pin::new(
            enrollment.network,
            enrollment.domains[slot as usize].key,
            metrics,
        )?;
        let destination = Receipt::verify(
            &map.destination,
            &targetpin,
            &enrollment.namespaces[slot as usize],
            &map.destination[170..202]
                .try_into()
                .map_err(|_| Error::Invalid)?,
            metrics,
        )?;
        if source.fields().digest != destination.fields().digest
            || source.fields().length != destination.fields().length
        {
            return Err(Error::Denied);
        }
    }
    Ok(())
}

impl Store {
    /// Commit a delivery-role handoff. The historical eligibility receipt stays
    /// byte-compatible; row 47, not row 30, withdraws covered normal GETs.
    pub fn migration_retirement_messages(
        &self,
        cap: &Capability13,
        intent: Id,
        proof: &wire::AnchorProof,
        coverage: [(&wire::Record, &wire::Translation); 2],
    ) -> Result<Vec<u8>> {
        self.authorize13(cap, true)?;
        let _guard = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
        self.guarded((|| {
            self.audit_inner()?;
            self.authorize13(cap, true)?;
            let config = self.migration_config()?.ok_or(Error::Denied)?;
            let view = RetirementView::parse(
                &self
                    .read(&mk(37, &intent), MAX_PACKAGE)?
                    .ok_or(Error::Denied)?,
                &config.enrollment,
            )?;
            if check(view.intent.identity())? != intent || view.inventory.source != config.slot {
                return Err(Error::Denied);
            }
            let receipt = self.migration_retirement_receipt(&config, &view, proof, coverage)?;
            let decision_key = mk(47, &intent);
            if let Some(saved) = self.read(&decision_key, MAX_METADATA)? {
                let (time, saved_proof, saved_coverage) =
                    self.migration_retirement_decision(&saved, &config)?;
                if check(saved_proof.encode())? != check(proof.encode())?
                    || saved_coverage
                        .iter()
                        .zip(coverage)
                        .any(|((a, m), (b, n))| a.bytes() != b.bytes() || m != n)
                    || time >= view.intent.retention_until
                    || self.required(&mk(30, &intent), 2048)? != receipt
                {
                    return Err(Error::ImmutableConflict);
                }
                self.barrier()?;
                return Ok(receipt);
            }
            let time = self.clock.seconds()?;
            let anchor = self.migration_anchor_at(proof, &config, time)?;
            self.migration_retirement_selection(&view, &anchor)?;
            self.migration_eligible_at(
                &view.intent,
                check(view.inventory.counts_for_capacity(self.config.capacity))?,
                proof,
                time,
            )?;
            // No new local obligation or changed reference may cross the cut.
            // This also compares prepared publications and their full controls.
            if let Some(saved) = self.read(&mk(30, &intent), 2048)? {
                if saved != receipt {
                    return Err(Error::ImmutableConflict);
                }
            }
            self.migration_retirement_recheck(&config, &view, false)?;
            if self.clock.seconds()? >= view.intent.retention_until {
                return Err(Error::Busy);
            }
            let mut decision = b"PNDRM20-DELIVERY-RETIRED\x01".to_vec();
            decision.extend(time.to_be_bytes());
            blob(&mut decision, &check(proof.encode())?)?;
            for (record, mapping) in coverage {
                blob(&mut decision, record.bytes())?;
                blob(&mut decision, &check(mapping.encode())?)?;
            }
            // The retained decision is also an ordinary migration metadata
            // record. Refuse before committing bytes that its existing reader
            // and audit envelope cannot reopen; no protocol bound is enlarged.
            if decision.len() > MAX_METADATA {
                return Err(Error::Busy);
            }
            let mut batch = WriteBatch::default();
            batch.put(mk(30, &intent), &receipt);
            batch.put(decision_key, decision);
            self.migration_finish_rows(&mut batch, intent, 3)?;
            self.migration_write(batch)?;
            self.audit_inner()?;
            Ok(receipt)
        })())
    }
    fn migration_retirement_receipt(
        &self,
        config: &Configuration,
        view: &RetirementView,
        proof: &wire::AnchorProof,
        coverage: [(&wire::Record, &wire::Translation); 2],
    ) -> Result<Vec<u8>> {
        let intent = check(view.intent.identity())?;
        for (index, (record, mapping)) in coverage.iter().enumerate() {
            verify_retirement_copy(
                &config.enrollment,
                view,
                proof,
                record,
                mapping,
                view.intent.new.slots[index],
                &self.metrics,
            )?;
        }
        let mut receipt = b"PNDRM13-RETIREMENT-ELIGIBLE\x01".to_vec();
        receipt.extend(intent);
        receipt.extend(view.identity());
        for (record, _) in coverage {
            blob(&mut receipt, record.bytes())?;
        }
        Ok(receipt)
    }
    fn migration_retirement_selection(
        &self,
        view: &RetirementView,
        anchor: &wire::NativeAnchor,
    ) -> Result<()> {
        check(anchor.activation_state())?;
        if anchor.arrangement_identity() != check(view.intent.new.identity())?
            || anchor.arrangement_generation() != view.intent.new.generation
        {
            return Err(Error::Denied);
        }
        Ok(())
    }
    fn migration_retirement_decision(
        &self,
        raw: &[u8],
        config: &Configuration,
    ) -> Result<(
        u64,
        wire::AnchorProof,
        [(wire::Record, wire::Translation); 2],
    )> {
        let mut reader = Reader::new(raw);
        if reader.take(b"PNDRM20-DELIVERY-RETIRED\x01".len())? != b"PNDRM20-DELIVERY-RETIRED\x01" {
            return Err(Error::IntegrityFailure);
        }
        let time = reader.u64()?;
        let proof = check(wire::AnchorProof::parse(
            reader.blob(wire::MAX_PROOF_BYTES)?,
        ))?;
        let mut coverage = Vec::new();
        for _ in 0..2 {
            coverage.push((
                check(wire::Record::parse(reader.blob(512)?, &config.enrollment))?,
                check(wire::Translation::parse(reader.blob(wire::MAX_WIRE_BYTES)?))?,
            ));
        }
        reader.end()?;
        Ok((
            time,
            proof,
            coverage.try_into().map_err(|_| Error::IntegrityFailure)?,
        ))
    }
    /// Validate with the committed service time, never today's service horizon.
    /// Expired assurance does not turn intact retained history into corruption.
    fn migration_retirement_audit(
        &self,
        intent: Id,
        raw: &[u8],
        config: &Configuration,
    ) -> Result<()> {
        let view = RetirementView::parse(
            &self.required(&mk(37, &intent), MAX_PACKAGE)?,
            &config.enrollment,
        )?;
        if check(view.intent.identity())? != intent || view.inventory.source != config.slot {
            return Err(Error::IntegrityFailure);
        }
        let (time, proof, coverage) = self.migration_retirement_decision(raw, config)?;
        let mut trust = pndr_directory::DirectoryTrust::new(
            config.enrollment.network,
            config.enrollment.directory_key,
        )
        .map_err(|_| Error::IntegrityFailure)?;
        let anchor = check(proof.verify(&config.enrollment, &mut trust, time))?;
        self.migration_retirement_selection(&view, &anchor)?;
        self.migration_eligible_at(
            &view.intent,
            check(view.inventory.counts_for_capacity(self.config.capacity))?,
            &proof,
            time,
        )?;
        if time >= view.intent.retention_until {
            return Err(Error::IntegrityFailure);
        }
        let receipt = self.migration_retirement_receipt(
            config,
            &view,
            &proof,
            [
                (&coverage[0].0, &coverage[0].1),
                (&coverage[1].0, &coverage[1].1),
            ],
        )?;
        if self.required(&mk(30, &intent), 2048)? != receipt {
            return Err(Error::IntegrityFailure);
        }
        self.migration_retirement_recheck(config, &view, true)
    }
    fn migration_retirement_recheck(
        &self,
        config: &Configuration,
        view: &RetirementView,
        committed: bool,
    ) -> Result<()> {
        let intent = check(view.intent.identity())?;
        let anchor = self.migration_historical_anchor(&view.anchor_proof, config)?;
        let (head, generation, session, _) = self.publication_migration_binding()?;
        if anchor.arrangement_identity() != check(view.intent.old.identity())?
            || anchor.native_head() != head
            || anchor.writer_generation() != generation
            || anchor.session() != session
        {
            return Err(Error::Denied);
        }
        let mut generated = BTreeSet::new();
        let mut normalized = BTreeMap::new();
        let view_key = mk(37, &intent);
        if self.required(&view_key, MAX_PACKAGE)? != view.encode()? {
            return Err(Error::IntegrityFailure);
        }
        generated.insert(view_key);
        // Only the exact immutable snapshot rows generated by this own cut are
        // excluded. Every other migration row remains part of the comparison.
        for item in &view.inventory.items {
            let row = mk(
                15,
                &object_key(&intent, &object_key(&[item.kind; 32], &item.key)),
            );
            let payload = self.required(&row, MAX_METADATA)?;
            if payload.len() as u64 != item.length || hash(&payload, &self.metrics) != item.digest {
                return Err(Error::IntegrityFailure);
            }
            generated.insert(row);
        }
        for kind in [30, 47] {
            let row = mk(kind, &intent);
            if self.read(&row, MAX_METADATA)?.is_some() {
                generated.insert(row);
            }
        }
        if committed {
            let envelope_key = mk(46, &intent);
            let entry_id = wire::digest(&envelope_key);
            let snapshot = self.required(
                &mk(
                    15,
                    &object_key(&intent, &object_key(&[wire::MIGRATION; 32], &entry_id)),
                ),
                MAX_METADATA,
            )?;
            let mut reader = Reader::new(&snapshot);
            if reader.blob(100)? != envelope_key {
                return Err(Error::IntegrityFailure);
            }
            let original = reader.blob(18)?.to_vec();
            reader.end()?;
            RowEnvelope::parse(&original, bookkeeping_record_limit(self.config.capacity))?;
            let mut expected = original.clone();
            expected[1] = 1;
            if self.required(&envelope_key, 18)? != expected {
                return Err(Error::IntegrityFailure);
            }
            normalized.insert(envelope_key, original);
            // The signed directory floor may advance after this historical
            // handoff. Authenticate both retained values and permit only an
            // increased generation (or the exact same signed value).
            let floor_key = mk(31, &ZERO);
            let floor_id = wire::digest(&floor_key);
            let snapshot = self.required(
                &mk(
                    15,
                    &object_key(&intent, &object_key(&[wire::MIGRATION; 32], &floor_id)),
                ),
                MAX_METADATA,
            )?;
            let mut reader = Reader::new(&snapshot);
            if reader.blob(100)? != floor_key {
                return Err(Error::IntegrityFailure);
            }
            let original = reader.blob(pndr_directory::MAX_ROSTER_BYTES)?.to_vec();
            reader.end()?;
            let current = self.required(&floor_key, pndr_directory::MAX_ROSTER_BYTES)?;
            let authenticate = |raw: &[u8]| {
                pndr_directory::DirectoryTrust::from_retained(
                    config.enrollment.network,
                    config.enrollment.directory_key,
                    raw,
                )
                .map_err(|_| Error::IntegrityFailure)
            };
            let old_generation = authenticate(&original)?.generation_floor();
            let current_generation = authenticate(&current)?.generation_floor();
            if current_generation < old_generation
                || (current_generation == old_generation && current != original)
            {
                return Err(Error::IntegrityFailure);
            }
            normalized.insert(floor_key, original);
        }
        let (current, _) = self.migration_inventory_view(
            config,
            &anchor,
            (&view.intent, DRAIN),
            &generated,
            &normalized,
        )?;
        if current != view.inventory {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// Called only by normal delivery GET under Store.write. Internal financial
    /// audits/readback still use association() and retain O/I/R and every byte.
    pub(super) fn migration_delivery_retired(&self, object: &Id) -> Result<bool> {
        let Some(config) = self.migration_config()? else {
            return Ok(false);
        };
        let mut rows = self.db.raw_iterator();
        rows.seek(b"m\x01\x2f");
        while rows.valid() && rows.key().is_some_and(|k| k.starts_with(b"m\x01\x2f")) {
            let intent: Id = rows.key().ok_or(Error::IntegrityFailure)?[3..]
                .try_into()
                .map_err(|_| Error::IntegrityFailure)?;
            let view = RetirementView::parse(
                &self.required(&mk(37, &intent), MAX_PACKAGE)?,
                &config.enrollment,
            )?;
            if view
                .inventory
                .items
                .iter()
                .any(|item| item.kind == wire::OBJECT && item.key == *object)
            {
                return Ok(true);
            }
            rows.next();
        }
        rows.status().map_err(|_| Error::IntegrityFailure)?;
        Ok(false)
    }
    fn migration_retirement_hold(&self) -> Result<(u64, u64)> {
        let mut holds = (0u64, 0u64);
        let mut iterator = self.db.raw_iterator();
        iterator.seek(b"m\x01\x28");
        while iterator.valid()
            && iterator
                .key()
                .is_some_and(|key| key.starts_with(b"m\x01\x28"))
        {
            let id: Id = iterator.key().ok_or(Error::IntegrityFailure)?[3..]
                .try_into()
                .map_err(|_| Error::IntegrityFailure)?;
            if self.read(&mk(39, &id), 512)?.is_none() {
                let raw = iterator.value().ok_or(Error::IntegrityFailure)?;
                let mut reader = Reader::new(raw);
                let count = reader.u64()?;
                let bytes = reader.u64()?;
                reader.end()?;
                let mut imported = (0u64, 0u64);
                let mut maps = self.db.raw_iterator();
                maps.seek(b"m\x01\x29");
                while maps.valid() && maps.key().is_some_and(|key| key.starts_with(b"m\x01\x29")) {
                    let mut record = Reader::new(maps.value().ok_or(Error::IntegrityFailure)?);
                    if record.id()? == id {
                        record.blob(318)?;
                        let destination = record.blob(318)?;
                        imported.0 += 1;
                        imported.1 = imported
                            .1
                            .checked_add(u32::from_be_bytes(
                                destination[202..206]
                                    .try_into()
                                    .map_err(|_| Error::IntegrityFailure)?,
                            ) as u64)
                            .ok_or(Error::IntegrityFailure)?;
                    }
                    maps.next();
                }
                maps.status().map_err(|_| Error::IntegrityFailure)?;
                holds.0 = holds
                    .0
                    .checked_add(
                        count
                            .checked_sub(imported.0)
                            .ok_or(Error::IntegrityFailure)?,
                    )
                    .ok_or(Error::IntegrityFailure)?;
                holds.1 = holds
                    .1
                    .checked_add(
                        bytes
                            .checked_sub(imported.1)
                            .ok_or(Error::IntegrityFailure)?,
                    )
                    .ok_or(Error::IntegrityFailure)?;
            }
            iterator.next();
        }
        iterator.status().map_err(|_| Error::IntegrityFailure)?;
        Ok(holds)
    }
}
