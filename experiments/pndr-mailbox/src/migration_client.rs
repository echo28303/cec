//! Ordinary S13 maintenance consumer. Each operation crosses the authenticated
//! node transport; this module never opens a provider database or signer.
use super::{Error, Result, migration as m, migration::wire as w};
use std::{
    io::Read,
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt},
            net::UnixStream,
        },
    },
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
static EXCHANGES: AtomicU64 = AtomicU64::new(0);
pub fn exchange_count() -> u64 {
    EXCHANGES.load(Ordering::SeqCst)
}

/// Validate a freshly authenticated source AUDIT before a quiescent reservation.
/// FREEZE separately closes the AUDIT-to-reservation race under Store's mutex.
pub fn native_quiescent_preflight(
    audit: &m::Audit13,
    expected_arrangement: super::protocol::Id,
) -> Result<()> {
    native_quiescent_preflight_for_capacity(
        audit,
        expected_arrangement,
        m::pndr_publication::Capacity::Legacy,
    )
}
pub fn native_quiescent_preflight_for_capacity(
    audit: &m::Audit13,
    expected_arrangement: super::protocol::Id,
    capacity: m::pndr_publication::Capacity,
) -> Result<()> {
    if audit.arrangement != expected_arrangement {
        return Err(Error::Denied);
    }
    let maximum = m::native_quiescent_import_maximum_for_capacity(capacity);
    if audit.funded[1] != 0
        || audit.funded[2] != 0
        || audit.funded[12] != 0
        || audit.funded[0] != audit.funded[10]
        || audit.objects > maximum.objects
        || audit.bytes > maximum.bytes
    {
        return Err(Error::Busy);
    }
    Ok(())
}

/// Directory capability bounds for the closed native payload profile. Positive
/// advertised completion support remains required, but the actual quiescent
/// reservation promises no future completions and keeps its payload totals.
pub fn native_quiescent_requirements(retention_seconds: u64) -> m::pndr_directory::Requirements {
    let payload = m::native_quiescent_import_maximum();
    let ordinary = m::finite_import_maximum();
    m::pndr_directory::Requirements {
        objects: payload.objects,
        bytes: payload.bytes,
        object_bytes: 65536,
        catalog_records: payload.records,
        control_records: payload.records,
        migration_records: payload.records,
        completion_objects: ordinary.completion_objects,
        completion_bytes: ordinary.completion_bytes,
        retention_seconds,
    }
}

/// Current capacity is selected by the authenticated original enrollment.
pub fn native_quiescent_requirements_for_capacity(
    capacity: m::pndr_publication::Capacity,
    retention_seconds: u64,
) -> m::pndr_directory::Requirements {
    let payload = m::native_quiescent_import_maximum_for_capacity(capacity);
    let ordinary = m::finite_import_maximum_for_capacity(capacity);
    m::pndr_directory::Requirements {
        objects: payload.objects,
        bytes: payload.bytes,
        object_bytes: capacity.max_object() as u64,
        catalog_records: payload.records,
        control_records: payload.records,
        migration_records: payload.records,
        completion_objects: ordinary.completion_objects,
        completion_bytes: ordinary.completion_bytes,
        retention_seconds,
    }
}

enum CompletionStage {
    Freeze,
    Install,
    Copy,
    Ready,
    Select,
    Acknowledge,
    ActivateSurvivor,
    ActivateTarget,
}
fn completion_stage<T>(stage: CompletionStage, result: Result<T>) -> Result<T> {
    #[cfg(feature = "s13-coordinator")]
    if let Err(error) = &result {
        let label = match stage {
            CompletionStage::Freeze => "FREEZE",
            CompletionStage::Install => "INSTALL",
            CompletionStage::Copy => "COPY",
            CompletionStage::Ready => "READY",
            CompletionStage::Select => "SELECT",
            CompletionStage::Acknowledge => "ACKNOWLEDGE",
            CompletionStage::ActivateSurvivor => "ACTIVATE_SURVIVOR",
            CompletionStage::ActivateTarget => "ACTIVATE_TARGET",
        };
        eprintln!("S13_MIGRATION_COMPLETE_{label}_CLASS={}", *error as u8);
    }
    #[cfg(not(feature = "s13-coordinator"))]
    let _ = stage;
    result
}

fn wire<T>(value: w::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Denied)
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
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, size: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(size).ok_or(Error::Invalid)?;
        let value = self.raw.get(self.at..end).ok_or(Error::Invalid)?;
        self.at = end;
        Ok(value)
    }
    fn blob(&mut self, maximum: usize) -> Result<&'a [u8]> {
        let size =
            u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Invalid)?) as usize;
        if size > maximum {
            return Err(Error::Invalid);
        }
        self.take(size)
    }
    fn end(&self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}

#[derive(Clone)]
pub struct Client {
    pub endpoint: PathBuf,
    pub capability: m::Capability13,
}
impl Client {
    /// A finite whole-response deadline applies even when a peer trickles bytes.
    pub fn call(&self, operation: u8, body: &[u8]) -> Result<Vec<u8>> {
        let mut query = [0; 32];
        getrandom::fill(&mut query).map_err(|_| Error::StorageUnavailable)?;
        self.call_with_query(operation, query, body)
    }
    pub fn call_with_query(
        &self,
        operation: u8,
        query: super::protocol::Id,
        body: &[u8],
    ) -> Result<Vec<u8>> {
        let request = m::request(operation, &self.capability, query, body)?;
        let response = self.exchange(&request)?;
        Ok(m::response_body(&response, operation, &query)?.to_vec())
    }
    /// Same-UID private socket transport for role-specific protocol controls.
    pub fn exchange(&self, request: &[u8]) -> Result<Vec<u8>> {
        exchange_frame(&self.endpoint, request)
    }
    pub fn reserve(
        &self,
        intent: &w::MigrationIntent,
        maximum: w::Counts,
        old: &w::AnchorProof,
    ) -> Result<w::Record> {
        let mut body = Vec::new();
        blob(&mut body, &wire(intent.encode())?)?;
        for value in [
            maximum.objects,
            maximum.bytes,
            maximum.records,
            maximum.metadata_bytes,
            maximum.completion_objects,
            maximum.completion_bytes,
        ] {
            body.extend(value.to_be_bytes());
        }
        blob(&mut body, &wire(old.encode())?)?;
        wire(w::Record::parse(
            &self.call_with_query(m::RESERVE_IMPORT, wire(intent.identity())?, &body)?,
            &old.enrollment,
        ))
    }
    pub fn freeze(
        &self,
        intent: &w::MigrationIntent,
        reservation: &w::Record,
        old: &w::AnchorProof,
    ) -> Result<m::FrozenPackage> {
        let mut body = Vec::new();
        blob(&mut body, &wire(intent.encode())?)?;
        blob(&mut body, reservation.bytes())?;
        blob(&mut body, &wire(old.encode())?)?;
        m::FrozenPackage::parse(
            &self.call_with_query(m::FREEZE, wire(intent.identity())?, &body)?,
            &old.enrollment,
        )
    }
    pub fn install(&self, package: &m::FrozenPackage) -> Result<()> {
        let mut body = vec![0];
        blob(&mut body, &package.encode()?)?;
        if !self
            .call_with_query(m::IMPORT_METADATA, w::digest(&body), &body)?
            .is_empty()
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    pub fn copy_entry(
        &self,
        target: &Client,
        package: &m::FrozenPackage,
        index: usize,
    ) -> Result<()> {
        let entry = package.inventory.items.get(index).ok_or(Error::Invalid)?;
        let intent = wire(package.intent.identity())?;
        let mut body = intent.to_vec();
        body.extend((index as u64).to_be_bytes());
        let raw = self.call_with_query(m::EXPORT_PAGE, w::digest(&body), &body)?;
        let mut reader = Reader { raw: &raw, at: 0 };
        if reader.take(1)? != [entry.kind] || reader.take(32)? != entry.key {
            return Err(Error::IntegrityFailure);
        }
        let payload = reader.blob(m::MAX_METADATA)?;
        reader.end()?;
        if payload.len() as u64 != entry.length
            || super::protocol::hash(payload, &super::Metrics::default()) != entry.digest
        {
            return Err(Error::IntegrityFailure);
        }
        let mut body = Vec::new();
        let operation = if entry.kind == w::OBJECT {
            body.extend(intent);
            body.extend(entry.key);
            blob(&mut body, payload)?;
            m::IMPORT_OBJECT
        } else {
            body.push(1);
            body.extend(intent);
            body.push(entry.kind);
            body.extend(entry.key);
            blob(&mut body, payload)?;
            m::IMPORT_METADATA
        };
        target.call_with_query(operation, w::digest(&body), &body)?;
        Ok(())
    }
    pub fn ready(
        &self,
        intent: super::protocol::Id,
        enrollment: &w::Enrollment,
    ) -> Result<(w::Record, w::Translation)> {
        let raw = self.call_with_query(m::READY, intent, &intent)?;
        let mut r = Reader { raw: &raw, at: 0 };
        let record = wire(w::Record::parse(r.blob(451)?, enrollment))?;
        let translation = wire(w::Translation::parse(r.blob(w::MAX_WIRE_BYTES)?))?;
        r.end()?;
        Ok((record, translation))
    }
    pub fn select(
        &self,
        intent: super::protocol::Id,
        ready: &w::Record,
        translation: &w::Translation,
        enrollment: &w::Enrollment,
    ) -> Result<w::Record> {
        let mut body = intent.to_vec();
        blob(&mut body, ready.bytes())?;
        blob(&mut body, &wire(translation.encode())?)?;
        wire(w::Record::parse(
            &self.call_with_query(m::SELECT, intent, &body)?,
            enrollment,
        ))
    }
    pub fn acknowledge(
        &self,
        intent: super::protocol::Id,
        selection: &w::Record,
        enrollment: &w::Enrollment,
    ) -> Result<w::Record> {
        let mut body = intent.to_vec();
        blob(&mut body, selection.bytes())?;
        wire(w::Record::parse(
            &self.call_with_query(m::ACCEPT_SELECTION, intent, &body)?,
            enrollment,
        ))
    }
    pub fn activate(&self, proof: &w::AnchorProof) -> Result<super::protocol::Id> {
        let mut body = Vec::new();
        blob(&mut body, &wire(proof.encode())?)?;
        self.call_with_query(m::ACTIVATE, w::digest(&wire(proof.encode())?), &body)?
            .try_into()
            .map_err(|_| Error::Invalid)
    }
    pub fn discover(&self) -> Result<Vec<u8>> {
        self.call(m::DISCOVER, &[])
    }
}

/// A callback can persist the exact intent and cut position before each action;
/// errors stop the transition and never thaw its old-generation barrier.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    Reserved,
    Frozen,
    ObjectPersisted,
    CopyComplete,
    Ready,
    Selected,
    Acknowledged,
    Activated,
}

pub struct Transition {
    pub proof: w::AnchorProof,
    pub package: m::FrozenPackage,
    pub selected_slot: u8,
}

/// Selects an authenticated eligible standby in canonical roster order. The
/// caller chooses the surviving current member, never the replacement member.
/// Only refusals before FREEZE permit trying another target. After FREEZE every
/// error retains the exact intent for an explicit resume rather than retrying a
/// different transition.
pub fn replace(
    original: &w::Enrollment,
    directory: &m::pndr_directory::VerifiedDirectory,
    old: &w::AnchorProof,
    survivor: u8,
    clients: &[Client; 4],
    maximum: w::Counts,
    requirements: &m::pndr_directory::Requirements,
    now: u64,
    request: super::protocol::Id,
    mut progress: impl FnMut(Progress, &w::MigrationIntent, &w::Record) -> Result<()>,
) -> Result<Transition> {
    wire(original.verify_directory(directory, now))?;
    wire(maximum.validate_for_capacity(original.capacity))?;
    let mut trust = m::pndr_directory::DirectoryTrust::from_retained(
        original.network,
        original.directory_key,
        directory.public_bytes(),
    )
    .map_err(|_| Error::Denied)?;
    let anchor = wire(old.verify(original, &mut trust, now))?;
    let old_arrangement =
        if let Some(previous) = old.epochs.iter().rev().find_map(|e| e.transition.as_ref()) {
            previous.intent.new.clone()
        } else {
            wire(w::Arrangement::genesis(original))?
        };
    if !old_arrangement.slots.contains(&survivor) {
        return Err(Error::Denied);
    }
    // A third edge is a finite-profile refusal even when roster exhaustion
    // would also leave no candidate. Do not conceal the bound as unavailability.
    if old_arrangement.generation >= w::MAX_REPLACEMENTS {
        return Err(Error::Denied);
    }
    if anchor.arrangement_identity() != wire(old_arrangement.identity())? {
        return Err(Error::Denied);
    }
    let mut used_slots = std::collections::BTreeSet::from(original.initial_slots);
    for epoch in &old.epochs {
        if let Some(transition) = &epoch.transition {
            used_slots.insert(transition.intent.target);
        }
    }
    let mut reserved = None;
    for descriptor in directory.descriptors() {
        let target = descriptor.slot;
        if used_slots.contains(&target) {
            continue;
        }
        if directory
            .qualifying_pair(
                &original.domains[survivor as usize].service,
                &descriptor.service,
                now,
                requirements,
            )
            .is_err()
        {
            continue;
        }
        let slots = [survivor, target];
        let intent = w::MigrationIntent {
            enrollment: wire(original.identity())?,
            request,
            old: old_arrangement.clone(),
            new: wire(old_arrangement.successor(original, slots))?,
            survivor,
            target,
            retention_until: original.retention_until,
        };
        match clients[target as usize].reserve(&intent, maximum, old) {
            Ok(reservation) => {
                reserved = Some((intent, reservation));
                break;
            }
            Err(Error::Denied | Error::Busy | Error::StorageUnavailable) => continue,
            Err(error) => return Err(error),
        }
    }
    let (intent, reservation) = reserved.ok_or(Error::Busy)?;
    progress(Progress::Reserved, &intent, &reservation)?;
    complete(original, old, clients, &intent, &reservation, &mut progress)
}

/// Resume uses the original immutable intent and reservation, including after a
/// lost SELECT reply. The wire services enforce exact retries and retained CAS.
pub fn complete(
    original: &w::Enrollment,
    old: &w::AnchorProof,
    clients: &[Client; 4],
    intent: &w::MigrationIntent,
    reservation: &w::Record,
    progress: &mut impl FnMut(Progress, &w::MigrationIntent, &w::Record) -> Result<()>,
) -> Result<Transition> {
    wire(intent.verify(original))?;
    let source = &clients[intent.survivor as usize];
    let target = &clients[intent.target as usize];
    let package = completion_stage(
        CompletionStage::Freeze,
        source.freeze(intent, reservation, old),
    )?;
    progress(Progress::Frozen, intent, reservation)?;
    completion_stage(CompletionStage::Install, target.install(&package))?;
    for index in 0..package.inventory.items.len() {
        completion_stage(
            CompletionStage::Copy,
            source.copy_entry(target, &package, index),
        )?;
        if package.inventory.items[index].kind == w::OBJECT {
            progress(Progress::ObjectPersisted, intent, reservation)?;
        }
    }
    progress(Progress::CopyComplete, intent, reservation)?;
    let id = wire(intent.identity())?;
    let (ready, translation) =
        completion_stage(CompletionStage::Ready, target.ready(id, original))?;
    wire(translation.verify(original, intent, &package.inventory))?;
    if ready.fields().kind != w::READY
        || ready.fields().actor != intent.target
        || ready.fields().intent != id
        || ready.fields().inventory
            != wire(package.inventory.commitment_for_capacity(original.capacity))?
        || ready.fields().counts != wire(package.inventory.counts_for_capacity(original.capacity))?
    {
        return Err(Error::IntegrityFailure);
    }
    progress(Progress::Ready, intent, reservation)?;
    let selected = completion_stage(
        CompletionStage::Select,
        source.select(id, &ready, &translation, original),
    )?;
    progress(Progress::Selected, intent, reservation)?;
    let ack = completion_stage(
        CompletionStage::Acknowledge,
        target.acknowledge(id, &selected, original),
    )?;
    progress(Progress::Acknowledged, intent, reservation)?;
    let transition = w::TransitionProof {
        intent: intent.clone(),
        inventory: package.inventory.clone(),
        translation,
        records: [
            reservation.bytes().to_vec(),
            package.freeze.bytes().to_vec(),
            ready.bytes().to_vec(),
            selected.bytes().to_vec(),
            ack.bytes().to_vec(),
        ],
    };
    let mut proof = old.clone();
    let last = proof.epochs.last_mut().ok_or(Error::Invalid)?;
    if last.transition.is_some() {
        return Err(Error::ImmutableConflict);
    }
    last.transition = Some(transition);
    proof.epochs.push(w::EpochProof {
        history: Vec::new(),
        transition: None,
    });
    let selected_id = completion_stage(CompletionStage::ActivateSurvivor, source.activate(&proof))?;
    if completion_stage(CompletionStage::ActivateTarget, target.activate(&proof))? != selected_id
        || selected_id != wire(intent.new.identity())?
    {
        return Err(Error::IntegrityFailure);
    }
    progress(Progress::Activated, intent, reservation)?;
    Ok(Transition {
        proof,
        package,
        selected_slot: intent.target,
    })
}

/// The maintained bounded authenticated Unix carrier, shared by typed provider
/// clients. Routing authority belongs to their independently retained kits.
pub fn exchange_frame(endpoint: &Path, request: &[u8]) -> Result<Vec<u8>> {
    super::laboratory::s23_admit_gateway(endpoint)?;
    if !endpoint.is_absolute() || endpoint.as_os_str().len() > 100 {
        return Err(Error::Denied);
    }
    super::private_root(endpoint.parent().ok_or(Error::Denied)?)?;
    let metadata = std::fs::symlink_metadata(endpoint).map_err(|_| Error::StorageUnavailable)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != unsafe { libc::geteuid() }
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(Error::Denied);
    }
    let mut stream = UnixStream::connect(endpoint).map_err(|_| Error::StorageUnavailable)?;
    let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    if unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            &mut peer as *mut _ as *mut _,
            &mut size,
        )
    } != 0
        || peer.uid != unsafe { libc::geteuid() }
    {
        return Err(Error::Denied);
    }
    stream
        .set_write_timeout(Some(Duration::from_secs(10)))
        .map_err(|_| Error::StorageUnavailable)?;
    super::laboratory::s23_admit_gateway(endpoint)?;
    super::laboratory::write_exchange_request(&mut stream, request)?;
    EXCHANGES.fetch_add(1, Ordering::SeqCst);
    // Original S23 aliases cover the separate connector's finite Tor
    // handshake and remote I/O. No error changes identity or retries bytes;
    // historical direct/local clients retain their 15s whole-response budget.
    let response_budget =
        super::laboratory::s23_gateway_response_budget(endpoint).unwrap_or(Duration::from_secs(15));
    let deadline = super::laboratory::s23_scoped_deadline(Instant::now() + response_budget);
    fn read(stream: &mut UnixStream, mut bytes: &mut [u8], deadline: Instant) -> Result<()> {
        while !bytes.is_empty() {
            let left = deadline
                .checked_duration_since(Instant::now())
                .filter(|d| !d.is_zero())
                .ok_or(Error::PersistenceUncertain)?;
            stream
                .set_read_timeout(Some(left))
                .map_err(|_| Error::StorageUnavailable)?;
            match stream.read(bytes) {
                Ok(0) => return Err(Error::PersistenceUncertain),
                Ok(n) => bytes = &mut bytes[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
                Err(_) => return Err(Error::PersistenceUncertain),
            }
        }
        Ok(())
    }
    let mut prefix = [0; 4];
    read(&mut stream, &mut prefix, deadline)?;
    let length = u32::from_be_bytes(prefix) as usize;
    if length > m::MAX_BODY + 51 {
        return Err(Error::Invalid);
    }
    let mut response = Vec::with_capacity(length + 4);
    response.extend(prefix);
    response.resize(length + 4, 0);
    read(&mut stream, &mut response[4..], deadline)?;
    Ok(response)
}
