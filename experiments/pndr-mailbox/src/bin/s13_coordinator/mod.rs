//! Owner-only S13 transport composition. No provider database, maintenance
//! signer, source keyring, expected wallet state, or parent latest proof is read.
//! PNDRS13C1: socket, work, original160, backend, original S13 kit, enrollment
//! executable, owner executable, initial owner-data, clock, signed roster;
//! each field is a u32BE UTF8 path. Optional pause path blob and pause mask:u8.
//! Executable paths are immutable, owner-owned artifact objects. All data paths
//! are under the new private S13 attempt; the socket must fit sockaddr_un.
use super::*;
use m13::pndr_directory as directory;
use pndr_mailbox::{migration as m13, migration::wire as aw, migration_client as mc};

pub(super) struct OwnerContext {
    admission_only: bool,
    original_kit: PathBuf,
    pair_path: PathBuf,
    arrangement: p::Id,
    admission_pair: p::Id,
    admission: [mc::Client; 2],
    pub(super) retention_until: u64,
}
/// Current-format callers reuse only the authenticated arrangement carrier.
/// Their own owner worker owns encryption; the historical S13 owner kit path
/// is deliberately unavailable through this context.
pub(super) fn install_admission_context(
    coordinator: &mut Coordinator,
    arrangement: p::Id,
    admission: [mc::Client; 2],
    retention_until: u64,
) -> Result<()> {
    coordinator.s13 = Some(OwnerContext {
        admission_only: true,
        original_kit: PathBuf::new(),
        pair_path: PathBuf::new(),
        arrangement,
        admission_pair: checked(coordinator.pair.identity())?,
        admission,
        retention_until,
    });
    Ok(())
}
struct S13 {
    coordinator: Coordinator,
    enrollment: aw::Enrollment,
    discovery: [mc::Client; 4],
    maintenance: [mc::Client; 4],
    all_services: [Service; 4],
    proof: aw::AnchorProof,
    directory_floor: Vec<u8>,
    proof_serial: u64,
    restore_context: Option<Vec<u8>>,
    retirement_copies: Vec<RetirementClosure>,
}
struct RetirementClosure {
    copy: m13::RetirementCopy,
    directory: PathBuf,
    slot: u8,
}
// Diagnostic-only classifications: no payload, identity or caller-selected text.
#[derive(Clone, Copy)]
#[repr(u8)]
enum FenceStep {
    Restore = 1,
    Anchor = 2,
    Activation = 3,
    Closure = 4,
    Catalog = 5,
    Grant = 6,
    Protect = 7,
    Proposal = 8,
    Control = 9,
    Deposit = 10,
    IntentProtect = 11,
    Associations = 12,
    Statement = 13,
    Reconcile = 14,
    Record = 15,
    Writer = 16,
    Bounds = 17,
}
#[derive(Clone, Copy)]
#[repr(u8)]
enum FenceDomain {
    Whole = 0,
    A = 1,
    B = 2,
    Unexpected = 3,
}
impl FenceDomain {
    fn from_index(domain: usize) -> Self {
        match domain {
            0 => Self::A,
            1 => Self::B,
            _ => Self::Unexpected,
        }
    }
}
fn fence_result<T>(
    output: &mut impl Write,
    step: FenceStep,
    domain: FenceDomain,
    result: Result<T>,
) -> Result<T> {
    if let Err(error) = &result {
        // Diagnostic output failure must not replace the operation's result.
        let _ = writeln!(
            output,
            "S13_OWNER_FENCE_FAILURE step={} domain={} class={}",
            step as u8, domain as u8, *error as u8,
        );
    }
    result
}
fn fence_step<T>(step: FenceStep, domain: FenceDomain, result: Result<T>) -> Result<T> {
    fence_result(&mut std::io::stderr().lock(), step, domain, result)
}
// Input is a complete authenticated catalog prefix; references remain DATA.
// Preserve the existing eligibility and covered union, independently per domain.
fn retained_closure_references(
    catalog: &c::VerifiedCatalogPrefix,
    closure_members: &[[u8; 140]],
    mut now: impl FnMut() -> Result<u64>,
) -> Result<(Vec<[u8; 64]>, std::collections::BTreeSet<[u8; 140]>)> {
    let mut covered = std::collections::BTreeSet::new();
    let mut candidates = Vec::new();
    for protected in catalog.retained_sets() {
        let fields = protected.fields();
        if protected.current_at(now()?).is_ok()
            && fields
                .members
                .iter()
                .all(|m| closure_members.contains(&encode_association(m)))
        {
            let members = fields
                .members
                .iter()
                .map(encode_association)
                .collect::<Vec<_>>();
            covered.extend(members.iter().copied());
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&fields.original_grant);
            reference[32..].copy_from_slice(&fields.original_request);
            candidates.push((reference, members, fields.until));
        }
    }
    // Preserve each member's maximum authenticated eligible horizon. Prefer
    // the reference covering the most remaining members at their required
    // horizons, with canonical reference ties. Deleting large covers before
    // singleton references can otherwise exhaust the unchanged closure bound.
    // This bounded greedy cover is not a minimum-cover proof. It changes no
    // stored row, membership, funding or obligation, and still refuses a cover
    // that leaves no room for the FENCE intent.
    let mut remaining = std::collections::BTreeMap::<[u8; 140], u64>::new();
    for (_, members, until) in &candidates {
        for member in members {
            let required = remaining.entry(*member).or_default();
            *required = (*required).max(*until);
        }
    }
    let mut retain = vec![false; candidates.len()];
    while !remaining.is_empty() {
        let mut best: Option<(usize, usize)> = None;
        for (index, (reference, members, until)) in candidates.iter().enumerate() {
            if retain[index] {
                continue;
            }
            let score = members
                .iter()
                .filter(|member| {
                    remaining
                        .get(*member)
                        .is_some_and(|required| until >= required)
                })
                .count();
            if score > 0
                && best.is_none_or(|(other, previous)| {
                    score > previous || score == previous && reference < &candidates[other].0
                })
            {
                best = Some((index, score));
            }
        }
        let (index, _) = best.ok_or(Error::Invalid)?;
        retain[index] = true;
        let (_, members, until) = &candidates[index];
        for member in members {
            if remaining
                .get(member)
                .is_some_and(|required| until >= required)
            {
                remaining.remove(member);
            }
        }
    }
    // Preserve canonical output order independently of greedy selection order.
    let references = candidates
        .into_iter()
        .zip(retain)
        .filter_map(|((reference, _, _), retain)| retain.then_some(reference))
        .collect();
    Ok((references, covered))
}
fn closure_set_room(sets: &[[u8; 64]]) -> Result<()> {
    closure_set_room_for_capacity(sets, w::Capacity::Legacy)
}
fn closure_set_room_for_capacity(sets: &[[u8; 64]], capacity: w::Capacity) -> Result<()> {
    l::need(sets.len() < capacity.max_sets())
}
fn archive_limit(expanded: bool, capacity: w::Capacity) -> Result<usize> {
    l::need(!expanded || capacity == w::Capacity::S18LabV1)?;
    Ok(if expanded { 3 } else { 2 })
}
fn s13_intent_bound(members: [usize; 2], sets: [usize; 2], capacity: w::Capacity) -> Result<usize> {
    l::need(
        members.iter().all(|n| *n < capacity.max_members())
            && sets.iter().all(|n| *n <= capacity.max_sets()),
    )?;
    let n = 919usize
        + if capacity == w::Capacity::Legacy {
            0
        } else {
            32
        }
        + 140 * (members[0] + members[1])
        + 64 * (sets[0] + sets[1]);
    l::need(n <= capacity.max_statement())?;
    Ok(n)
}

fn wire<T>(v: aw::Result<T>) -> Result<T> {
    v.map_err(|_| Error::Denied)
}
pub(super) fn admission(c: &Coordinator, i: usize, request: &[u8]) -> Result<Vec<u8>> {
    let context = c.s13.as_ref().ok_or(Error::Denied)?;
    let client = context.admission.get(i).ok_or(Error::Denied)?;
    let service = c.services.get(i).ok_or(Error::Denied)?;
    l::need(
        context.admission_pair == checked(c.pair.identity())?
            && client.endpoint == service.endpoint
            && client.capability.right() == m13::DISCOVERY
            && client.capability.namespace() == service.enrollment.namespace,
    )?;
    // Keep the exact S10 request inside the authenticated current arrangement.
    // These original per-service scopes came from the owner-authenticated kit.
    let mut body = context.arrangement.to_vec();
    l::blob(&mut body, request)?;
    client.call(m13::ADMISSION, &body)
}
fn s13_path(path: &Path) -> Result<()> {
    l::inside(path)?;
    let text = path.to_str().ok_or(Error::Invalid)?;
    l::need(
        (path.starts_with(l::PRIVATE_S13)
            || path.starts_with(l::PRIVATE_S20)
            || l::is_s21_path(path))
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | "..")),
    )
}
fn private_dir(path: &Path) -> Result<()> {
    s13_path(path)?;
    if !path.exists() {
        std::fs::create_dir(path).map_err(|_| Error::StorageUnavailable)?;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| Error::StorageUnavailable)?;
    }
    pndr_mailbox::private_root(path).map(|_| ())
}
fn executable(r: &mut l::Cursor<'_>) -> Result<PathBuf> {
    let path = PathBuf::from(std::str::from_utf8(r.blob(4096)?).map_err(|_| Error::Invalid)?);
    immutable_executable_hash(&path)?;
    Ok(path)
}
fn capture(command: &mut std::process::Command, work: &Path, label: &str) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let receipt = work.join(format!("{label}.exit"));
    if receipt.exists() {
        return child_exit_success(&l::read(&receipt, 64)?);
    }
    let mut outputs = Vec::new();
    for extension in ["stdout", "stderr"] {
        outputs.push(
            std::fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(work.join(format!("{label}.{extension}")))
                .map_err(|_| Error::StorageUnavailable)?,
        );
    }
    command
        .stdin(std::process::Stdio::null())
        .stdout(outputs.remove(0))
        .stderr(outputs.remove(0));
    bounded_child(command, 180, &receipt)?;
    Ok(())
}
pub(super) fn owner(c: &mut Coordinator, role: u8, fields: &[u8]) -> Result<Vec<u8>> {
    let context = c.s13.as_ref().ok_or(Error::Denied)?;
    l::need(!context.admission_only)?;
    let mut raw = Zeroizing::new(b"PNDRS13Y\x01".to_vec());
    raw.push(role);
    path_blob(&mut raw, &c.original)?;
    path_blob(&mut raw, &c.backend)?;
    path_blob(&mut raw, &context.original_kit)?;
    path_blob(&mut raw, &context.pair_path)?;
    let mut r = l::Cursor::new(fields);
    // Existing algorithms supply their legacy backend/kit prefix. The S13
    // wrapper authenticates those roles explicitly before the bounded payload.
    l::need(r.path()? == c.backend)?;
    if matches!(role, 3 | 4 | 5 | 11) {
        l::need(r.path()? == c.kit)?;
    }
    let prefix = 4
        + c.backend.to_str().ok_or(Error::Invalid)?.len()
        + if matches!(role, 3 | 4 | 5 | 11) {
            4 + c.kit.to_str().ok_or(Error::Invalid)?.len()
        } else {
            0
        };
    raw.extend(fields.get(prefix..).ok_or(Error::Invalid)?);
    let id = c.serial;
    c.serial = c.serial.checked_add(1).ok_or(Error::Busy)?;
    let plan = c.work.join(format!("owner-{id:04}.plan"));
    l::write(&plan, &raw)?;
    capture(
        std::process::Command::new(&c.owner).arg(&plan),
        &c.work,
        &format!("owner-{id:04}"),
    )?;
    Ok(Vec::new())
}
// A settled A record is sent to B only when a subsequent operation actually
// needs the complete predecessor. Stopping original A after the prior settled
// write therefore leaves B's real authenticated resolved four-record prefix,
// never a manufactured/deleted A settlement or a full5 proof hidden in DATA.
pub(super) fn retain_previous(c: &Coordinator) -> Result<()> {
    let previous = match c.current() {
        Ok(tx) => tx,
        Err(Error::MissingObject) => return Ok(()),
        Err(error) => return Err(error),
    };
    certificate(&c.pair, &previous)?;
    c.call(
        1,
        v::RETAIN_TERMINAL,
        &c.services[1].recovery,
        checked(previous.statement.identity())?,
        &previous.encode()?,
    )?;
    Ok(())
}
fn parse_journal(
    raw: &[u8],
    endpoint: &Path,
    pin: &p::Pin,
    right: u8,
    metrics: &Metrics,
) -> Result<(j::Enrollment, j::Capability12)> {
    let mut r = l::Cursor::new(raw);
    r.tag(b"PNDRS12G\x01")?;
    let n = u16::from_be_bytes(r.array()?) as usize;
    l::need(r.take(n)? == endpoint.to_str().ok_or(Error::Invalid)?.as_bytes())?;
    let e = j::Enrollment::parse(r.take(444)?, pin, metrics)?;
    let capability = j::Capability12::parse(r.take(j::CAP_LEN12)?, pin, metrics)?;
    let grant = if right == j::READ {
        e.lane.read_grant
    } else {
        e.lane.recovery_grant
    };
    l::need(*capability.fields() == cap_fields(&e, right, 0, [0; 32], grant))?;
    r.end()?;
    Ok((e, capability))
}
fn parse_catalog(
    raw: &[u8],
    endpoint: &Path,
    pin: &p::Pin,
    metrics: &Metrics,
) -> Result<c::Enrollment> {
    let mut r = l::Cursor::new(raw);
    r.tag(b"PNDRS13R\x01")?;
    let n = u16::from_be_bytes(r.array()?) as usize;
    l::need(r.take(n)? == endpoint.to_str().ok_or(Error::Invalid)?.as_bytes())?;
    l::need(r.array::<32>()? == *pin.network() && r.array::<32>()? == *pin.public_key())?;
    let namespace = r.array()?;
    let catalog = r.array()?;
    let config = r.array()?;
    let max = u64::from_be_bytes(r.array()?);
    let account = r.array()?;
    let policy = r.array()?;
    let generation = u64::from_be_bytes(r.array()?);
    let discover = c::Discover::parse(r.take(243)?, pin, metrics)?;
    let read = p::Capability::parse(r.take(226)?, pin, metrics)?;
    r.end()?;
    c::Enrollment::new(
        pin.clone(),
        namespace,
        catalog,
        config,
        max,
        account,
        policy,
        generation,
        discover,
        read,
        metrics,
    )
}
fn scopes(
    raw: &[u8],
    e: &aw::Enrollment,
    metrics: &Metrics,
) -> Result<([Service; 4], [mc::Client; 4], [mc::Client; 4])> {
    let mut r = l::Cursor::new(raw);
    r.tag(b"PNDRS13P\x01")?;
    l::need(r.array::<32>()? == wire(e.identity())?)?;
    let mut services = Vec::new();
    let mut clients = Vec::new();
    let mut maintenance = Vec::new();
    for slot in 0..4 {
        l::need(r.byte()? == slot as u8)?;
        let endpoint =
            PathBuf::from(std::str::from_utf8(r.blob(100)?).map_err(|_| Error::Invalid)?);
        s13_path(&endpoint)?;
        let pin = p::Pin::new(e.network, e.domains[slot].key, metrics)?;
        l::need(*pin.service() == e.domains[slot].service)?;
        let catalog = parse_catalog(r.blob(2048)?, &endpoint, &pin, metrics)?;
        let (enrollment, read) = parse_journal(r.blob(2048)?, &endpoint, &pin, j::READ, metrics)?;
        let (same, recovery) = parse_journal(r.blob(2048)?, &endpoint, &pin, j::RECOVERY, metrics)?;
        l::need(
            same.encode() == enrollment.encode()
                && enrollment.identity(metrics) == e.domains[slot].enrollment
                && enrollment.namespace == e.namespaces[slot]
                && catalog.namespace() == &enrollment.namespace,
        )?;
        let admission = r.blob(8192)?;
        let mut a = l::Cursor::new(admission);
        a.tag(b"PNDRS12H\x01")?;
        l::need(a.array::<32>()? == *pin.service())?;
        let n = a.byte()?;
        l::need(n == 3)?;
        let mut puts = Vec::new();
        for _ in 0..n {
            puts.push(p::Capability::parse_for_capacity(
                a.take(226)?,
                &pin,
                metrics,
                e.capacity,
            )?);
        }
        let n = a.byte()?;
        l::need(n > 0 && n <= 8)?;
        let mut funded = Vec::new();
        for _ in 0..n {
            funded.push(a::Permission::verify(a.take(338)?, &pin, metrics)?);
        }
        a.end()?;
        let migration = m13::MigrationCredentials::parse(r.blob(2048)?, &pin)?;
        l::need(
            migration.slot == slot as u8
                && migration.enrollment == wire(e.identity())?
                && migration.namespace == e.namespaces[slot],
        )?;
        clients.push(mc::Client {
            endpoint: endpoint.clone(),
            capability: migration.discovery,
        });
        maintenance.push(mc::Client {
            endpoint: endpoint.clone(),
            capability: migration.maintenance,
        });
        services.push(Service {
            endpoint,
            enrollment,
            catalog,
            read,
            recovery,
            writer: None,
            puts,
            funded,
        });
    }
    r.end()?;
    Ok((
        services.try_into().map_err(|_| Error::Invalid)?,
        clients.try_into().map_err(|_| Error::Invalid)?,
        maintenance.try_into().map_err(|_| Error::Invalid)?,
    ))
}
// Credentials are intentionally duplicated only inside this owner role. No
// maintenance process receives this complete structure or its owner key access.
fn service_copy(s: &Service) -> Service {
    Service {
        endpoint: s.endpoint.clone(),
        enrollment: s.enrollment.clone(),
        catalog: s.catalog.clone(),
        read: s.read.clone(),
        recovery: s.recovery.clone(),
        writer: None,
        puts: s.puts.clone(),
        funded: s.funded.clone(),
    }
}
fn anchor(proof: &aw::AnchorProof, e: &aw::Enrollment, now: u64) -> Result<aw::NativeAnchor> {
    let mut trust =
        directory::DirectoryTrust::new(e.network, e.directory_key).map_err(|_| Error::Denied)?;
    wire(proof.verify(e, &mut trust, now))
}
fn directory_generation(e: &aw::Enrollment, raw: &[u8]) -> Result<u64> {
    let trust = directory::DirectoryTrust::from_retained(e.network, e.directory_key, raw)
        .map_err(|_| Error::Denied)?;
    trust.generation_floor().ok_or(Error::Invalid)
}
fn historical_anchor(proof: &aw::AnchorProof, e: &aw::Enrollment) -> Result<aw::NativeAnchor> {
    directory_generation(e, &proof.directory)?;
    let body = proof
        .directory
        .get(
            ..proof
                .directory
                .len()
                .checked_sub(64)
                .ok_or(Error::Invalid)?,
        )
        .ok_or(Error::Invalid)?;
    let roster = directory::Roster::parse(body).map_err(|_| Error::Denied)?;
    // This verifies retained historical DATA only. Current eligibility below
    // always uses the actual clock and the separately durable directory floor.
    anchor(proof, e, roster.not_before)
}
impl S13 {
    fn current_candidate(
        &mut self,
        proof: &aw::AnchorProof,
        now: u64,
    ) -> Result<Option<aw::NativeAnchor>> {
        let generation = directory_generation(&self.enrollment, &proof.directory)?;
        let floor = directory_generation(&self.enrollment, &self.directory_floor)?;
        if generation < floor {
            return Ok(None);
        }
        let mut trust = directory::DirectoryTrust::from_retained(
            self.enrollment.network,
            self.enrollment.directory_key,
            &self.directory_floor,
        )
        .map_err(|_| Error::Denied)?;
        trust
            .verify(&proof.directory, now)
            .map_err(|_| Error::Denied)?;
        // Persist exact authenticated public floor bytes before treating a new
        // generation as current. This never rewrites an arrangement or history.
        self.coordinator.stable(
            &self
                .coordinator
                .work
                .join(format!("directory-floor-{generation}")),
            &proof.directory,
        )?;
        self.directory_floor = proof.directory.clone();
        wire(proof.verify(&self.enrollment, &mut trust, now)).map(Some)
    }
    fn discover(&mut self) -> Result<()> {
        let now = self.coordinator.now()?;
        let mut selected: Option<(aw::NativeAnchor, aw::AnchorProof)> = None;
        let mut unavailable = 0;
        let mut observed = Vec::new();
        for client in self.discovery.clone() {
            let response = match client.discover() {
                Ok(raw) => raw,
                Err(Error::StorageUnavailable) => {
                    unavailable += 1;
                    continue;
                }
                Err(e) => return Err(e),
            };
            let mut r = l::Cursor::new(&response);
            let enrolled = wire(aw::Enrollment::parse(r.blob(16384)?))?;
            l::need(enrolled == self.enrollment)?;
            let proof = r.blob(aw::MAX_PROOF_BYTES)?;
            let transitions = r.byte()?;
            l::need(transitions <= 2)?;
            for _ in 0..transitions {
                r.blob(aw::MAX_WIRE_BYTES)?;
            }
            r.end()?;
            if !proof.is_empty() {
                let proof = wire(aw::AnchorProof::parse(proof))?;
                let Some(verified) = self.current_candidate(&proof, now)? else {
                    let history = historical_anchor(&proof, &self.enrollment)?;
                    observed.push((
                        history.arrangement_identity(),
                        history.arrangement_generation(),
                        history.floors(),
                    ));
                    continue;
                };
                observed.push((
                    verified.arrangement_identity(),
                    verified.arrangement_generation(),
                    verified.floors(),
                ));
                if selected
                    .as_ref()
                    .is_some_and(|(_, old)| old.directory != self.directory_floor)
                {
                    selected = None;
                }
                if let Some((previous, previous_proof)) = &selected {
                    let previous: &aw::NativeAnchor = previous;
                    if verified.arrangement_generation() == previous.arrangement_generation() {
                        l::need(
                            verified.arrangement_identity() == previous.arrangement_identity(),
                        )?;
                        // Longer fully authenticated history is allowed only
                        // when it contains the previous known exact floors.
                        let old = previous.floors();
                        for (domain, floor) in old.iter().enumerate() {
                            l::need(
                                verified.covers_position(
                                    previous.arrangement_identity(),
                                    previous.arrangement_generation(),
                                    domain as u8,
                                    floor.revision,
                                    floor.cut,
                                ) || previous.covers_position(
                                    verified.arrangement_identity(),
                                    verified.arrangement_generation(),
                                    domain as u8,
                                    verified.floors()[domain].revision,
                                    verified.floors()[domain].cut,
                                ),
                            )?;
                        }
                        let extent = |proof: &aw::AnchorProof| {
                            proof
                                .epochs
                                .last()
                                .map(|epoch| {
                                    (
                                        epoch.history.len(),
                                        epoch.history.last().map(|h| h.records.len()).unwrap_or(0),
                                    )
                                })
                                .unwrap_or((0, 0))
                        };
                        if extent(&proof) > extent(previous_proof) {
                            selected = Some((verified, proof));
                        }
                    } else if verified.arrangement_generation() > previous.arrangement_generation()
                    {
                        l::need(verified.contains_arrangement(
                            previous.arrangement_identity(),
                            previous.arrangement_generation(),
                        ))?;
                        selected = Some((verified, proof));
                    } else {
                        l::need(previous.contains_arrangement(
                            verified.arrangement_identity(),
                            verified.arrangement_generation(),
                        ))?;
                    }
                } else {
                    selected = Some((verified, proof));
                }
            }
        }
        l::need(unavailable < 4)?;
        let proof = if let Some((_, proof)) = selected {
            proof
        } else {
            aw::AnchorProof {
                enrollment: self.enrollment.clone(),
                directory: self.directory_floor.clone(),
                epochs: vec![aw::EpochProof {
                    history: Vec::new(),
                    transition: None,
                }],
            }
        };
        let verified = anchor(&proof, &self.enrollment, now)?;
        // Retained owner floors are a lower bound, never a global latest oracle.
        let previous = historical_anchor(&self.proof, &self.enrollment)?;
        l::need(verified.contains_arrangement(
            previous.arrangement_identity(),
            previous.arrangement_generation(),
        ))?;
        for (domain, floor) in previous.floors().iter().enumerate() {
            l::need(verified.covers_position(
                previous.arrangement_identity(),
                previous.arrangement_generation(),
                domain as u8,
                floor.revision,
                floor.cut,
            ))?;
        }
        for (arrangement, generation, floors) in observed {
            l::need(verified.contains_arrangement(arrangement, generation))?;
            for (domain, floor) in floors.iter().enumerate() {
                l::need(verified.covers_position(
                    arrangement,
                    generation,
                    domain as u8,
                    floor.revision,
                    floor.cut,
                ))?;
            }
        }
        let pair = verified.pair().clone();
        let mut chosen = Vec::new();
        let mut admission = Vec::new();
        for d in &pair.domains {
            let i = self
                .enrollment
                .domains
                .iter()
                .position(|x| x.service == d.service)
                .ok_or(Error::Denied)?;
            let mut service = service_copy(&self.all_services[i]);
            if checked(self.coordinator.pair.identity())? == checked(pair.identity())? {
                if let Some(old) =
                    self.coordinator.services.iter().find(|old| {
                        old.enrollment.pin.service() == service.enrollment.pin.service()
                    })
                {
                    service.writer = old.writer.clone();
                }
            }
            chosen.push(service);
            admission.push(self.discovery[i].clone());
        }
        let context = self.coordinator.s13.as_mut().ok_or(Error::Denied)?;
        context.arrangement = verified.arrangement_identity();
        context.admission_pair = checked(pair.identity())?;
        context.admission = admission.try_into().map_err(|_| Error::Invalid)?;
        self.coordinator.services = chosen.try_into().map_err(|_| Error::Invalid)?;
        self.coordinator.pair = pair;
        self.proof = proof;
        self.discover_retirement_copies(&verified)
            .map_err(|error| {
                eprintln!("S13_COORDINATOR_RETIREMENT_DISCOVERY_CLASS={}", error as u8);
                error
            })?;
        self.persist_proof()?;
        Ok(())
    }
    /// Start from enrolled endpoints and DISCOVERY rights only. No latest
    /// locator, object list, controller answer or provider database is supplied.
    fn discover_retirement_copies(&mut self, selected: &aw::NativeAnchor) -> Result<()> {
        let mut copies = Vec::new();
        for (slot, client) in self.discovery.iter().enumerate() {
            for index in 0..=2u8 {
                let response = match client.call(m13::RETIREMENT_COPY, &[3, index]) {
                    Ok(raw) => raw,
                    Err(Error::StorageUnavailable) => break,
                    Err(error) => return Err(error),
                };
                if response == [0] {
                    break;
                }
                l::need(response.first() == Some(&1) && index < 2)?;
                let copy = m13::RetirementCopy::parse(
                    &response[1..],
                    &self.enrollment,
                    slot as u8,
                    &self.coordinator.m,
                )?;
                let predecessor = historical_anchor(&copy.proof, &self.enrollment)?;
                l::need(selected.contains_arrangement(
                    predecessor.arrangement_identity(),
                    predecessor.arrangement_generation(),
                ))?;
                for (domain, floor) in predecessor.floors().iter().enumerate() {
                    l::need(selected.covers_position(
                        predecessor.arrangement_identity(),
                        predecessor.arrangement_generation(),
                        domain as u8,
                        floor.revision,
                        floor.cut,
                    ))?;
                }
                // Retain every authenticated source dependency before the
                // normal recovery path can use this copy's translation edges.
                // These remain source DATA, never executable target controls.
                let recovered = self.recovered_path()?;
                private_dir(&recovered)?;
                let directory = recovered.join(format!(
                    "delivery-closure-{}",
                    hex_id(&copy.view.identity())
                ));
                private_dir(&directory)?;
                for (item_index, item) in copy.view.inventory.items.iter().enumerate() {
                    if item.kind == aw::OBJECT {
                        continue;
                    }
                    let record = directory.join(format!("record-{item_index:04}"));
                    // Every provider's bundle and ancestry were freshly checked.
                    // Reuse identical source DATA only after bounded reread and
                    // verification against this authenticated frozen view.
                    let raw = match std::fs::symlink_metadata(&record) {
                        Ok(_) => l::read(&record, m13::MAX_METADATA)?.to_vec(),
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            let mut request = vec![4];
                            request.extend(copy.view.identity());
                            request.extend((item_index as u64).to_be_bytes());
                            client.call(m13::RETIREMENT_COPY, &request)?
                        }
                        Err(_) => return Err(Error::StorageUnavailable),
                    };
                    copy.verify_metadata(item_index, &raw, &self.coordinator.m)?;
                    self.coordinator.stable(&record, &raw)?;
                }
                let bundle = directory.join(format!("copy-{slot}"));
                let encoded = copy.encode()?;
                if !bundle.exists() {
                    l::write(&bundle, &encoded)?;
                }
                l::need(l::read(&bundle, m13::MAX_BODY)?.as_slice() == encoded.as_slice())?;
                copies.push(RetirementClosure {
                    copy,
                    directory,
                    slot: slot as u8,
                });
            }
        }
        self.retirement_copies = copies;
        Ok(())
    }
    fn audit_retirement_closures(&self) -> Result<()> {
        for closure in &self.retirement_copies {
            let raw = l::read(
                &closure.directory.join(format!("copy-{}", closure.slot)),
                m13::MAX_BODY,
            )?;
            l::need(raw.as_slice() == closure.copy.encode()?.as_slice())?;
            let copy = m13::RetirementCopy::parse(
                &raw,
                &self.enrollment,
                closure.slot,
                &self.coordinator.m,
            )?;
            for (index, item) in copy.view.inventory.items.iter().enumerate() {
                if item.kind == aw::OBJECT {
                    continue;
                }
                let raw = l::read(
                    &closure.directory.join(format!("record-{index:04}")),
                    m13::MAX_METADATA,
                )?;
                copy.verify_metadata(index, &raw, &self.coordinator.m)?;
            }
        }
        Ok(())
    }
    fn persist_proof(&mut self) -> Result<()> {
        let path = self
            .coordinator
            .work
            .join(format!("discovered-proof-{:04}", self.proof_serial));
        self.coordinator
            .stable(&path, &wire(self.proof.encode())?)?;
        self.proof_serial = self.proof_serial.checked_add(1).ok_or(Error::Busy)?;
        let pair_path = self
            .coordinator
            .work
            .join(format!("selected-pair-{:04}", self.proof_serial));
        self.coordinator
            .stable(&pair_path, &checked(self.coordinator.pair.encode())?)?;
        self.coordinator
            .s13
            .as_mut()
            .ok_or(Error::Denied)?
            .pair_path = pair_path;
        Ok(())
    }
    fn record(&mut self, tx: &v::Transaction) -> Result<()> {
        certificate(&self.coordinator.pair, tx)?;
        let epoch = self.proof.epochs.last_mut().ok_or(Error::Invalid)?;
        let statement = checked(tx.statement.encode())?;
        if !epoch.history.iter().any(|h| h.statement == statement) {
            l::need(epoch.history.len() < aw::MAX_HISTORY)?;
            epoch.history.push(aw::HistoryProof {
                statement,
                records: tx.records.iter().map(|r| r.bytes().to_vec()).collect(),
            });
        }
        anchor(&self.proof, &self.enrollment, self.coordinator.now()?)?;
        self.persist_proof()
    }
}
impl S13 {
    fn resolved_receipt(
        &self,
        source_slot: usize,
        original: &[u8; 140],
        current_slot: usize,
        catalog: &c::VerifiedCatalogPrefix,
    ) -> Result<p::Receipt> {
        resolved_receipt_data(
            &self.enrollment,
            &self.proof,
            &self
                .retirement_copies
                .iter()
                .map(|copy| &copy.copy.translation)
                .collect::<Vec<_>>(),
            source_slot,
            original,
            current_slot,
            catalog,
            &self.coordinator.m,
        )
    }
    fn statement_source(&self, root_only: bool) -> Result<(w::Pair, w::Statement)> {
        let native = anchor(&self.proof, &self.enrollment, self.coordinator.now()?)?
            .native_binding()
            .clone();
        let mut selected = None;
        for source in proof_history(&self.enrollment, &self.proof)? {
            let statement = source.transaction.statement;
            if source.native_committed
                && statement.native.archive_digest == native.archive_digest
                && statement.native.head == native.head
                && (!root_only || statement.kind == w::PUBLISH || selected.is_none())
            {
                selected = Some((source.pair, statement));
            }
        }
        selected.ok_or(Error::MissingObject)
    }
    fn restored(&mut self) -> Result<[w::Closure; 2]> {
        self.audit_retirement_closures()?;
        if self.proof.epochs.len() == 1 && self.proof.epochs[0].history.is_empty() {
            return self.initial_restored();
        }
        let (root_pair, source) = self.statement_source(true)?;
        let (closure_pair, closure_source) = self.statement_source(false)?;
        let recovered = self.recovered_path()?;
        let c = &mut self.coordinator;
        private_dir(&recovered)?;
        let catalogs = [c.catalog(0)?, c.catalog(1)?];
        let selected_slots: Vec<usize> = c
            .pair
            .domains
            .iter()
            .map(|d| {
                self.enrollment
                    .domains
                    .iter()
                    .position(|x| x.service == d.service)
                    .ok_or(Error::Denied)
            })
            .collect::<Result<_>>()?;
        let root_slots: Vec<usize> = root_pair
            .domains
            .iter()
            .map(|d| {
                self.enrollment
                    .domains
                    .iter()
                    .position(|x| x.service == d.service)
                    .ok_or(Error::Denied)
            })
            .collect::<Result<_>>()?;
        let closure_slots: Vec<usize> = closure_pair
            .domains
            .iter()
            .map(|d| {
                self.enrollment
                    .domains
                    .iter()
                    .position(|x| x.service == d.service)
                    .ok_or(Error::Denied)
            })
            .collect::<Result<_>>()?;
        let _ = c;
        let mut translated = Vec::new();
        for (target, catalog) in catalogs.iter().enumerate() {
            let mut candidate = None;
            for origin in 0..2 {
                let mut members = Vec::new();
                for original in &closure_source.closure[origin].members {
                    match self.resolved_receipt(
                        closure_slots[origin],
                        original,
                        selected_slots[target],
                        catalog,
                    ) {
                        Ok(receipt) => members
                            .push(encode_association(&a::Association::from_receipt(&receipt))),
                        Err(_) => {
                            members.clear();
                            break;
                        }
                    }
                }
                if members.len() == closure_source.closure[origin].members.len() {
                    let root = self.resolved_receipt(
                        closure_slots[origin],
                        &closure_source.closure[origin].root,
                        selected_slots[target],
                        catalog,
                    )?;
                    candidate = Some(w::Closure {
                        root: encode_association(&a::Association::from_receipt(&root)),
                        members,
                        sets: Vec::new(),
                    });
                    break;
                }
            }
            translated.push(candidate.ok_or(Error::Denied)?);
        }
        // Settled ABORT and nonselected authenticated proposals retain their
        // ciphertext/control obligations. A new current root does not erase
        // them; take every signed historical closure through exact mappings.
        let mut epoch_pair = wire(aw::Arrangement::genesis(&self.enrollment))?
            .pair(&self.enrollment)
            .map_err(|_| Error::Denied)?;
        for epoch in &self.proof.epochs {
            let slots: Vec<usize> = epoch_pair
                .domains
                .iter()
                .map(|d| {
                    self.enrollment
                        .domains
                        .iter()
                        .position(|x| x.service == d.service)
                        .ok_or(Error::Denied)
                })
                .collect::<Result<_>>()?;
            for history in &epoch.history {
                let retained = checked(w::Statement::parse_for_capacity(
                    &history.statement,
                    self.enrollment.capacity,
                ))?;
                for target in 0..2 {
                    let mut found = None;
                    for origin in 0..2 {
                        let mapped = retained.closure[origin]
                            .members
                            .iter()
                            .map(|member| {
                                self.resolved_receipt(
                                    slots[origin],
                                    member,
                                    selected_slots[target],
                                    &catalogs[target],
                                )
                                .map(|receipt| {
                                    encode_association(&a::Association::from_receipt(&receipt))
                                })
                            })
                            .collect::<Result<Vec<_>>>();
                        if let Ok(mapped) = mapped {
                            found = Some(mapped);
                            break;
                        }
                    }
                    for member in found.ok_or(Error::Denied)? {
                        if !translated[target].members.contains(&member) {
                            translated[target].members.push(member);
                        }
                    }
                    l::need(
                        translated[target].members.len() < self.enrollment.capacity.max_members(),
                    )?;
                }
            }
            if let Some(t) = &epoch.transition {
                epoch_pair = wire(t.intent.new.pair(&self.enrollment))?;
            }
        }
        let mut material = None;
        for origin in 0..2 {
            let root_at = source.closure[origin]
                .members
                .iter()
                .position(|m| m == &source.closure[origin].root)
                .ok_or(Error::Denied)?;
            let start = root_at.checked_sub(23).ok_or(Error::Denied)?;
            for target in 0..2 {
                let mut receipts = Vec::new();
                for original in &source.closure[origin].members[start..=root_at] {
                    match self.resolved_receipt(
                        root_slots[origin],
                        original,
                        selected_slots[target],
                        &catalogs[target],
                    ) {
                        Ok(receipt) => receipts.push(receipt),
                        Err(_) => {
                            receipts.clear();
                            break;
                        }
                    }
                }
                if receipts.len() == 24 {
                    material = Some((origin, target, start, receipts));
                    break;
                }
            }
            if material.is_some() {
                break;
            }
        }
        let (origin, target, start, receipts) = material.ok_or(Error::Denied)?;
        let content = recovered.join("content");
        private_dir(&content)?;
        for (n, receipt) in receipts.iter().enumerate() {
            let bytes = self.coordinator.fetch(target, receipt)?;
            self.coordinator.stable(
                &if n < 23 {
                    content.join(format!("content-{n:02}"))
                } else {
                    recovered.join("root")
                },
                &bytes,
            )?;
        }
        let mut associations = b"PNDRS12Y\x01".to_vec();
        associations.push(if start == 0 { 0 } else { 1 });
        for n in 0..23 {
            for closure in &source.closure {
                associations.extend(*closure.members.get(start + n).ok_or(Error::Denied)?);
            }
        }
        self.coordinator
            .stable(&recovered.join("associations"), &associations)?;
        let original_pair = recovered.join("root-pair");
        self.coordinator
            .stable(&original_pair, &checked(root_pair.encode())?)?;
        if !recovered.join("owner-data").exists() {
            let old = self
                .coordinator
                .s13
                .as_ref()
                .ok_or(Error::Denied)?
                .pair_path
                .clone();
            self.coordinator
                .s13
                .as_mut()
                .ok_or(Error::Denied)?
                .pair_path = original_pair;
            let mut fields = Vec::new();
            for path in [
                &self.coordinator.backend,
                &self.coordinator.kit,
                &recovered.join("root"),
                &content,
                &recovered.join("associations"),
            ] {
                path_blob(&mut fields, path)?;
            }
            fields.push(origin as u8);
            for path in [
                recovered.join("native-archive"),
                recovered.join("native-descriptor"),
                recovered.join("owner-data"),
            ] {
                path_blob(&mut fields, &path)?;
            }
            let result = self.coordinator.owner(5, &fields);
            self.coordinator
                .s13
                .as_mut()
                .ok_or(Error::Denied)?
                .pair_path = old;
            result?;
        }
        let native = anchor(&self.proof, &self.enrollment, self.coordinator.now()?)?
            .native_binding()
            .clone();
        let archive = l::read(&recovered.join("native-archive"), 4 * 1024 * 1024)?;
        l::need(
            archive.len() as u64 == native.archive_length
                && p::hash(&archive, &self.coordinator.m) == native.archive_digest,
        )?;
        self.coordinator.state = recovered.join("owner-data");
        translated.try_into().map_err(|_| Error::Invalid)
    }
    fn protect_closure(
        &self,
        dir: &Path,
        domain: usize,
        closure: &mut w::Closure,
    ) -> Result<usize> {
        let domain_tag = FenceDomain::from_index(domain);
        let catalog = fence_step(
            FenceStep::Catalog,
            domain_tag,
            self.coordinator.catalog(domain),
        )?;
        let (mut sets, covered) =
            retained_closure_references(&catalog, &closure.members, || self.coordinator.now())?;
        let mut groups = std::collections::BTreeMap::<usize, Vec<a::Association>>::new();
        for member in &closure.members {
            if !covered.contains(member) {
                let association = decode_association(member)?;
                let slot = fence_step(
                    FenceStep::Grant,
                    domain_tag,
                    self.coordinator.services[domain]
                        .puts
                        .iter()
                        .position(|put| put.grant().id == association.grant)
                        .ok_or(Error::Denied),
                )?;
                groups.entry(slot).or_default().push(association);
            }
        }
        let mut batch = 0;
        for (slot, members) in groups {
            for members in members.chunks(8) {
                sets.push(fence_step(
                    FenceStep::Protect,
                    domain_tag,
                    self.coordinator.protect(dir, domain, batch, slot, members),
                )?);
                batch += 1;
            }
        }
        fence_step(
            FenceStep::Bounds,
            domain_tag,
            closure_set_room_for_capacity(&sets, self.enrollment.capacity),
        )?;
        closure.sets = sets;
        Ok(batch)
    }
    fn fence(&mut self, closure: [w::Closure; 2]) -> Result<v::Transaction> {
        let mask = self.coordinator.pause_mask;
        self.coordinator.pause_mask = 0;
        let result = self.fence_impl(closure, false);
        self.coordinator.pause_mask = mask;
        result
    }
    fn recovered_path(&self) -> Result<PathBuf> {
        let verified = anchor(&self.proof, &self.enrollment, self.coordinator.now()?)?;
        Ok(self.coordinator.work.join(format!(
            "recovered-{}-{}",
            verified.arrangement_generation(),
            self.proof
                .epochs
                .last()
                .ok_or(Error::Invalid)?
                .history
                .len()
        )))
    }
    fn fence_impl(
        &mut self,
        mut closure: [w::Closure; 2],
        prepare_only: bool,
    ) -> Result<v::Transaction> {
        let generation = if prepare_only {
            anchor(&self.proof, &self.enrollment, self.coordinator.now()?)?.writer_generation()
        } else {
            let context = self.restore_context.as_ref().ok_or(Error::Denied)?;
            u64::from_be_bytes(
                context
                    .get(233..241)
                    .ok_or(Error::Invalid)?
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            )
        };
        let dir = self.coordinator.work.join(format!(
            "s13-{}-fence-{generation}",
            if prepare_only { "unknown" } else { "owner" }
        ));
        private_dir(&dir)?;
        let path = dir.join("statement");
        let statement = if path.exists() {
            checked(w::Statement::parse_for_capacity(
                &l::read(&path, self.enrollment.capacity.max_statement())?,
                self.enrollment.capacity,
            ))?
        } else {
            let verified = fence_step(
                FenceStep::Anchor,
                FenceDomain::Whole,
                anchor(&self.proof, &self.enrollment, self.coordinator.now()?),
            )?;
            fence_step(
                FenceStep::Activation,
                FenceDomain::Whole,
                wire(verified.activation_state()),
            )?;
            let mut expected = [[0; 112]; 2];
            let mut batches = [0; 2];
            for i in 0..2 {
                // The original P3 initial observations are retained independently
                // of the arrangement's v1 publication cuts.
                let f = self.coordinator.services[i]
                    .enrollment
                    .initial(&self.coordinator.m);
                let mut raw = f.revision.to_be_bytes().to_vec();
                raw.extend(f.cut);
                raw.extend(f.selected);
                raw.extend(f.generation.to_be_bytes());
                raw.extend(f.session);
                expected[i] = raw.try_into().map_err(|_| Error::Invalid)?;
                let domain_tag = FenceDomain::from_index(i);
                batches[i] = fence_step(
                    FenceStep::Closure,
                    domain_tag,
                    self.protect_closure(&dir, i, &mut closure[i]),
                )?;
                let proposal = fence_step(
                    FenceStep::Proposal,
                    domain_tag,
                    self.coordinator.proposed_set(
                        &dir,
                        i,
                        batches[i],
                        2,
                        vec![self.control_limit()],
                    ),
                )?;
                let mut reference = [0; 64];
                reference[..32].copy_from_slice(&proposal.0);
                reference[32..].copy_from_slice(&proposal.1);
                closure[i].sets.push(reference);
            }
            let mut native = verified.native_binding().clone();
            native.parent = native.head;
            let mut statement = w::Statement {
                capacity: self.enrollment.capacity,
                pair: checked(self.coordinator.pair.identity())?,
                request: self.coordinator.id(&dir.join("publication-request"))?,
                kind: w::FENCE,
                generation: verified.writer_generation(),
                session: verified.session(),
                native,
                intents: [[0; 140]; 2],
                closure,
                expected,
                next_session: self.coordinator.id(&dir.join("next-session"))?,
                next_grants: [
                    self.coordinator.id(&dir.join("next-grant-0"))?,
                    self.coordinator.id(&dir.join("next-grant-1"))?,
                ],
            };
            let preimage = checked(checked(w::Intent::new(statement.clone()))?.encode())?;
            let slot = (0..6)
                .find(|slot| {
                    !self
                        .coordinator
                        .work
                        .join(format!("control-log-{slot}"))
                        .exists()
                })
                .ok_or(Error::Busy)?;
            let cipher = fence_step(
                FenceStep::Control,
                FenceDomain::Whole,
                self.coordinator.control(&dir, slot, &preimage),
            )?;
            let bytes = l::read(&cipher, self.control_limit() as usize)?;
            for i in 0..2 {
                let domain_tag = FenceDomain::from_index(i);
                let association = fence_step(
                    FenceStep::Deposit,
                    domain_tag,
                    self.coordinator.deposit(&dir, i, 24, 2, &bytes),
                )?;
                let reference = fence_step(
                    FenceStep::IntentProtect,
                    domain_tag,
                    self.coordinator.protect(
                        &dir,
                        i,
                        batches[i],
                        2,
                        std::slice::from_ref(&association),
                    ),
                )?;
                l::need(statement.closure[i].sets.last() == Some(&reference))?;
                statement.intents[i] = encode_association(&association);
                statement.closure[i].members.push(statement.intents[i]);
            }
            fence_step(
                FenceStep::Associations,
                FenceDomain::Whole,
                self.retain_associations(&dir, 24..25),
            )?;
            fence_step(
                FenceStep::Statement,
                FenceDomain::Whole,
                self.coordinator
                    .stable(&path, &checked(statement.encode())?),
            )?;
            statement
        };
        if prepare_only {
            retain_previous(&self.coordinator)?;
            let a = checked(w::Record::parse(
                &self.coordinator.call(
                    0,
                    v::PREPARE,
                    &self.coordinator.services[0].recovery,
                    statement.request,
                    &v::prepare_body(&statement, None)?,
                )?,
                &self.coordinator.pair,
            ))?;
            let b = checked(w::Record::parse(
                &self.coordinator.call(
                    1,
                    v::PREPARE,
                    &self.coordinator.services[1].recovery,
                    statement.request,
                    &v::prepare_body(&statement, Some(&a))?,
                )?,
                &self.coordinator.pair,
            ))?;
            let tx = v::Transaction {
                statement: statement.clone(),
                records: vec![a, b],
            };
            let epoch = self.proof.epochs.last_mut().ok_or(Error::Invalid)?;
            let statement_bytes = checked(statement.encode())?;
            if !epoch.history.iter().any(|h| h.statement == statement_bytes) {
                epoch.history.push(aw::HistoryProof {
                    statement: checked(statement.encode())?,
                    records: tx.records.iter().map(|r| r.bytes().to_vec()).collect(),
                });
            }
            let verified = anchor(&self.proof, &self.enrollment, self.coordinator.now()?)?;
            l::need(wire(verified.activation_state()).is_err())?;
            self.persist_proof()?;
            return Ok(tx);
        }
        let tx = fence_step(
            FenceStep::Reconcile,
            FenceDomain::Whole,
            self.coordinator.reconcile(&statement, false),
        )?;
        fence_step(FenceStep::Record, FenceDomain::Whole, self.record(&tx))?;
        fence_step(
            FenceStep::Writer,
            FenceDomain::Whole,
            self.coordinator
                .install_writer(&certificate(&self.coordinator.pair, &tx)?),
        )?;
        Ok(tx)
    }
}
impl S13 {
    fn retain_associations(&self, dir: &Path, ordinals: std::ops::Range<usize>) -> Result<()> {
        let mut receipts = Vec::new();
        for ordinal in ordinals {
            for domain in 0..2 {
                receipts.push(l::read(
                    &dir.join(format!("receipt-{domain}-{ordinal:02}")),
                    p::RECEIPT_LEN,
                )?);
            }
        }
        if receipts.is_empty() {
            return Ok(());
        }
        l::need(receipts.len() <= m13::RETAIN_ASSOCIATIONS_MAX_COUNT)?;
        let mut body = (receipts.len() as u16).to_be_bytes().to_vec();
        for raw in &receipts {
            l::blob(&mut body, raw)?;
        }
        for service in &self.coordinator.services {
            let slot = self
                .enrollment
                .domains
                .iter()
                .position(|d| d.service == *service.enrollment.pin.service())
                .ok_or(Error::Denied)?;
            l::need(
                self.maintenance[slot]
                    .call(m13::RETAIN_ASSOCIATIONS, &body)?
                    .is_empty(),
            )?;
        }
        Ok(())
    }
    fn expanded(&self) -> bool {
        l::is_s21_path(&self.coordinator.work)
    }
    fn archive_limit(&self) -> Result<usize> {
        archive_limit(self.expanded(), self.enrollment.capacity)
    }
    fn control_limit(&self) -> u32 {
        if self.enrollment.capacity == w::Capacity::S18LabV1 {
            61129
        } else {
            38980
        }
    }
    fn archive_bindings(&self) -> Result<Vec<w::NativeBinding>> {
        archive_bindings_data(&self.enrollment, &self.proof, self.archive_limit()?)
    }
    fn publication_version(&self, binding: &w::NativeBinding) -> Result<usize> {
        let bindings = self.archive_bindings()?;
        let version = match bindings.iter().position(|old| old.head == binding.head) {
            Some(index) => {
                l::need(bindings[index] == *binding)?;
                index
            }
            None => bindings.len(),
        };
        l::need(version > 0 && version < self.archive_limit()?)?;
        Ok(version)
    }
    fn prior_archive_lengths(&self, version: usize) -> Result<Vec<Vec<u64>>> {
        let bindings = self.archive_bindings()?;
        let mut versions = Vec::new();
        for binding in bindings.iter().take(version) {
            let mut found = None;
            for epoch in &self.proof.epochs {
                for history in &epoch.history {
                    let statement = checked(w::Statement::parse_for_capacity(
                        &history.statement,
                        self.enrollment.capacity,
                    ))?;
                    if statement.native.head == binding.head {
                        let root_at = statement.closure[0]
                            .members
                            .iter()
                            .position(|m| m == &statement.closure[0].root)
                            .ok_or(Error::Denied)?;
                        let start = root_at.checked_sub(23).ok_or(Error::Denied)?;
                        found = Some(
                            statement.closure[0].members[start..=root_at]
                                .iter()
                                .map(|m| decode_association(m).map(|a| u64::from(a.length)))
                                .collect::<Result<Vec<_>>>()?,
                        );
                        break;
                    }
                }
                if found.is_some() {
                    break;
                }
            }
            versions.push(found.ok_or(Error::MissingObject)?);
        }
        l::need(versions.len() == version)?;
        Ok(versions)
    }
    fn packed(
        &mut self,
        binding: &w::NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
        version: usize,
    ) -> Result<[w::Closure; 2]> {
        l::need(
            version < self.archive_limit()?
                && archive.len() as u64 == binding.archive_length
                && p::hash(archive, &self.coordinator.m) == binding.archive_digest,
        )?;
        let dir = self.coordinator.work.join(format!("s13-version-{version}"));
        private_dir(&dir)?;
        self.coordinator
            .stable(&dir.join("native-binding"), &binding.encode())?;
        self.coordinator
            .stable(&dir.join("native-descriptor"), descriptor)?;
        self.coordinator
            .stable(&dir.join("native-archive"), archive)?;
        let state = if version == 0 {
            self.coordinator.state.clone()
        } else {
            let state = dir.join("owner-data");
            if !state.exists() {
                let mut fields = Vec::new();
                for path in [
                    &self.coordinator.backend,
                    &self.coordinator.kit,
                    &self.coordinator.state,
                    &dir.join("native-descriptor"),
                    &dir.join("native-binding"),
                    &state,
                ] {
                    path_blob(&mut fields, path)?;
                }
                self.coordinator.owner(11, &fields)?;
            }
            state
        };
        let content = dir.join("content");
        private_dir(&content)?;
        let draft = dir.join("draft");
        if !draft.exists() {
            let mut fields = Vec::new();
            for path in [
                &self.coordinator.backend,
                &self.coordinator.kit,
                &state,
                &dir.join("native-descriptor"),
                &dir.join("native-archive"),
                &dir.join("native-binding"),
                &content,
                &draft,
            ] {
                path_blob(&mut fields, path)?;
            }
            self.coordinator.owner(3, &fields)?;
        }
        let mut rows: [Vec<a::Association>; 2] = [Vec::new(), Vec::new()];
        let mut sets: [Vec<[u8; 64]>; 2] = [Vec::new(), Vec::new()];
        let allocation_version = if self.expanded() { 0 } else { version };
        let batches: Vec<Vec<usize>> = if allocation_version == 0 {
            vec![
                (0..8).collect(),
                (15..23).collect(),
                (8..15).chain(std::iter::once(23)).collect(),
            ]
        } else {
            vec![(0..8).collect(), (8..16).collect(), (16..24).collect()]
        };
        let mut lengths = Vec::new();
        for n in 0..23 {
            lengths.push(l::read(&content.join(format!("content-{n:02}")), 65536)?.len() as u64);
        }
        lengths.push(if dir.join("root").exists() {
            l::read(&dir.join("root"), 65536)?.len() as u64
        } else {
            65536
        });
        // Freeze the complete allocation plan before admitting the first new
        // provider obligation. Actual S10 tickets and funded protection remain
        // the service-side accounting authority.
        let mut versions = self.prior_archive_lengths(version)?;
        versions.push(lengths.clone());
        let (prior_members, prior_sets) = if version == 0 {
            ([0usize; 2], [0usize; 2])
        } else {
            let (_, previous) = self.statement_source(false)?;
            (
                [
                    previous.closure[0].members.len(),
                    previous.closure[1].members.len(),
                ],
                [
                    previous.closure[0].sets.len(),
                    previous.closure[1].sets.len(),
                ],
            )
        };
        let plain_bound = s13_intent_bound(
            [prior_members[0] + 24, prior_members[1] + 24],
            [prior_sets[0] + 4, prior_sets[1] + 4],
            self.enrollment.capacity,
        )?;
        let control_lengths = self.coordinator.projected_controls(&dir, plain_bound)?;
        l::cumulative_preflight_for_capacity(
            &versions,
            &control_lengths,
            self.enrollment.capacity,
        )?;
        let new_control = *control_lengths.last().ok_or(Error::Invalid)? as u32;
        for i in 0..2 {
            let prefix = self.coordinator.catalog(i)?;
            let mut planned = Vec::new();
            for (batch, ordinals) in batches.iter().enumerate() {
                planned.push(self.coordinator.proposed_set(
                    &dir,
                    i,
                    batch,
                    grant_slot(allocation_version, ordinals[0]),
                    ordinals.iter().map(|n| lengths[*n] as u32).collect(),
                )?);
            }
            planned.push(
                self.coordinator
                    .proposed_set(&dir, i, 3, 2, vec![new_control])?,
            );
            let mut missing = 0;
            for ordinal in 0..25 {
                let object = self
                    .coordinator
                    .id(&dir.join(format!("request-{i}-{ordinal:02}")))?;
                if !prefix.objects().iter().any(|r| r.fields().object == object) {
                    missing += 1;
                }
            }
            l::schedule_preflight_for_capacity(
                &prefix,
                &planned,
                missing,
                self.enrollment.capacity,
            )?;
        }
        for i in 0..2 {
            let order: Vec<usize> = if allocation_version == 0 {
                (0..8).chain(15..23).chain(8..15).collect()
            } else {
                (0..23).collect()
            };
            let mut pending = vec![None; 23];
            for n in order {
                let bytes = l::read(&content.join(format!("content-{n:02}")), 65536)?;
                pending[n] = Some(self.coordinator.deposit(
                    &dir,
                    i,
                    n,
                    grant_slot(allocation_version, n),
                    &bytes,
                )?);
                for (batch, ordinals) in batches[..2].iter().enumerate() {
                    if ordinals.last() == Some(&n) {
                        let members = ordinals
                            .iter()
                            .map(|n| pending[*n].clone().ok_or(Error::IntegrityFailure))
                            .collect::<Result<Vec<_>>>()?;
                        sets[i].push(self.coordinator.protect(
                            &dir,
                            i,
                            batch,
                            grant_slot(allocation_version, n),
                            &members,
                        )?);
                    }
                }
            }
            rows[i] = pending
                .into_iter()
                .map(|a| a.ok_or(Error::IntegrityFailure))
                .collect::<Result<Vec<_>>>()?;
        }
        let mut associations = b"PNDRS12Y\x01".to_vec();
        associations.push(version as u8);
        for n in 0..23 {
            for row in &rows {
                row[n].encode(&mut associations);
            }
        }
        let path = dir.join("associations");
        self.coordinator.stable(&path, &associations)?;
        let root = dir.join("root");
        if !root.exists() {
            let mut fields = Vec::new();
            for path in [
                &self.coordinator.backend,
                &self.coordinator.kit,
                &draft,
                &content,
                &path,
                &root,
            ] {
                path_blob(&mut fields, path)?;
            }
            self.coordinator.owner(4, &fields)?;
        }
        let bytes = l::read(&root, 65536)?;
        for i in 0..2 {
            rows[i].push(self.coordinator.deposit(
                &dir,
                i,
                23,
                grant_slot(allocation_version, 23),
                &bytes,
            )?);
            let members = batches[2]
                .iter()
                .map(|n| rows[i][*n].clone())
                .collect::<Vec<_>>();
            sets[i].push(self.coordinator.protect(
                &dir,
                i,
                2,
                grant_slot(allocation_version, 23),
                &members,
            )?);
        }
        self.retain_associations(&dir, 0..24)?;
        self.coordinator.state = state;
        Ok(std::array::from_fn(|i| w::Closure {
            root: encode_association(&rows[i][23]),
            members: rows[i].iter().map(encode_association).collect(),
            sets: sets[i].clone(),
        }))
    }
    fn initial_restored(&mut self) -> Result<[w::Closure; 2]> {
        let manifest = DataManifest::parse(&l::read(
            &self.coordinator.work.join("initial-closure"),
            24576,
        )?)?;
        l::need(
            manifest.pair == checked(self.coordinator.pair.identity())?
                && manifest.archive_digest == self.enrollment.initial_native.archive_digest
                && manifest.archive_length == self.enrollment.initial_native.archive_length,
        )?;
        let dir = self.recovered_path()?;
        private_dir(&dir)?;
        let content = dir.join("content");
        private_dir(&content)?;
        for i in 0..2 {
            let catalog = self.coordinator.catalog(i)?;
            for (n, member) in manifest.closure[i].members.iter().enumerate() {
                let receipt = catalog
                    .objects()
                    .iter()
                    .find(|r| encode_association(&a::Association::from_receipt(r)) == *member)
                    .ok_or(Error::Denied)?;
                let bytes = self.coordinator.fetch(i, receipt)?;
                if i == 0 {
                    self.coordinator.stable(
                        &if n < 23 {
                            content.join(format!("content-{n:02}"))
                        } else {
                            dir.join("root")
                        },
                        &bytes,
                    )?;
                }
            }
            let mut closure = manifest.closure[i].clone();
            self.protect_closure(&dir, i, &mut closure)?;
            l::need(
                closure
                    .sets
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>()
                    == manifest.closure[i].sets.iter().copied().collect(),
            )?;
        }
        let assoc = l::read(
            &self.coordinator.work.join("s13-version-0/associations"),
            8192,
        )?;
        self.coordinator.stable(&dir.join("associations"), &assoc)?;
        if !dir.join("owner-data").exists() {
            let mut fields = Vec::new();
            for path in [
                &self.coordinator.backend,
                &self.coordinator.kit,
                &dir.join("root"),
                &content,
                &dir.join("associations"),
            ] {
                path_blob(&mut fields, path)?;
            }
            fields.push(0);
            for path in [
                dir.join("native-archive"),
                dir.join("native-descriptor"),
                dir.join("owner-data"),
            ] {
                path_blob(&mut fields, &path)?;
            }
            self.coordinator.owner(5, &fields)?;
        }
        let archive = l::read(&dir.join("native-archive"), 4 * 1024 * 1024)?;
        l::need(
            archive.len() as u64 == manifest.archive_length
                && p::hash(&archive, &self.coordinator.m) == manifest.archive_digest
                && p::hash(
                    &l::read(&dir.join("native-descriptor"), 2 * 1024 * 1024)?,
                    &self.coordinator.m,
                ) == manifest.descriptor_digest,
        )?;
        self.coordinator.state = dir.join("owner-data");
        Ok(manifest.closure)
    }
    fn bootstrap(&mut self) -> Result<()> {
        l::need(self.proof.epochs.len() == 1 && self.proof.epochs[0].history.is_empty())?;
        let verified = anchor(&self.proof, &self.enrollment, self.coordinator.now()?)?;
        for slot in self.enrollment.initial_slots {
            l::need(
                self.maintenance[slot as usize].activate(&self.proof)?
                    == verified.arrangement_identity(),
            )?;
        }
        let parent = self.coordinator.state.parent().ok_or(Error::Denied)?;
        let descriptor = l::read(&parent.join("native-descriptor"), 2 * 1024 * 1024)?;
        let archive = l::read(&parent.join("native-archive"), 4 * 1024 * 1024)?;
        let binding = self.enrollment.initial_native.clone();
        let closure = self.packed(&binding, &descriptor, &archive, 0)?;
        let manifest = DataManifest {
            pair: checked(self.coordinator.pair.identity())?,
            request: self
                .coordinator
                .id(&self.coordinator.work.join("initial-request"))?,
            archive_digest: binding.archive_digest,
            archive_length: binding.archive_length,
            descriptor_digest: p::hash(&descriptor, &self.coordinator.m),
            closure,
        };
        self.coordinator.stable(
            &self.coordinator.work.join("initial-closure"),
            &manifest.encode()?,
        )
    }
    fn publish(
        &mut self,
        binding: w::NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> Result<v::Transaction> {
        l::need(self.coordinator.services.iter().all(|s| s.writer.is_some()))?;
        let current = self.coordinator.current()?;
        certificate(&self.coordinator.pair, &current)?;
        l::need(
            binding.archive_length == archive.len() as u64
                && binding.archive_digest == p::hash(archive, &self.coordinator.m),
        )?;
        let version = self.publication_version(&binding)?;
        let dir = self.coordinator.work.join(if self.expanded() {
            format!("s13-publication-{version}")
        } else {
            "s13-publication".to_owned()
        });
        private_dir(&dir)?;
        let path = dir.join("statement");
        if path.exists() {
            let retained = checked(w::Statement::parse_for_capacity(
                &l::read(&path, self.enrollment.capacity.max_statement())?,
                self.enrollment.capacity,
            ))?;
            l::need(retained.native == binding)?;
            let version_dir = self.coordinator.work.join(format!("s13-version-{version}"));
            self.coordinator
                .stable(&version_dir.join("native-binding"), &binding.encode())?;
            self.coordinator
                .stable(&version_dir.join("native-descriptor"), descriptor)?;
            self.coordinator
                .stable(&version_dir.join("native-archive"), archive)?;
            let tx = self.coordinator.reconcile(&retained, false)?;
            self.record(&tx)?;
            return Ok(tx);
        }
        l::need(binding.parent == current.statement.native.head)?;
        let mut closure = self.packed(&binding, descriptor, archive, version)?;
        for i in 0..2 {
            let mut members = current.statement.closure[i].members.clone();
            for member in &closure[i].members {
                if !members.contains(member) {
                    members.push(*member);
                }
            }
            let mut sets = current.statement.closure[i].sets.clone();
            for reference in &closure[i].sets {
                if !sets.contains(reference) {
                    sets.push(*reference);
                }
            }
            closure[i].members = members;
            closure[i].sets = sets;
        }
        let statement = if path.exists() {
            let s = checked(w::Statement::parse_for_capacity(
                &l::read(&path, self.enrollment.capacity.max_statement())?,
                self.enrollment.capacity,
            ))?;
            l::need(s.native == binding)?;
            s
        } else {
            let writer = self.coordinator.services[0]
                .writer
                .as_ref()
                .ok_or(Error::Denied)?
                .fields();
            let expected = [[0; 112]; 2];
            for i in 0..2 {
                let proposal =
                    self.coordinator
                        .proposed_set(&dir, i, 0, 2, vec![self.control_limit()])?;
                let mut reference = [0; 64];
                reference[..32].copy_from_slice(&proposal.0);
                reference[32..].copy_from_slice(&proposal.1);
                closure[i].sets.push(reference);
            }
            let mut s = w::Statement {
                capacity: self.enrollment.capacity,
                pair: checked(self.coordinator.pair.identity())?,
                request: self.coordinator.id(&dir.join("publication-request"))?,
                kind: w::PUBLISH,
                generation: writer.generation,
                session: writer.session,
                native: binding,
                intents: [[0; 140]; 2],
                closure,
                expected,
                next_session: [0; 32],
                next_grants: [[0; 32]; 2],
            };
            let preimage = checked(checked(w::Intent::new(s.clone()))?.encode())?;
            let slot = (0..6)
                .find(|slot| {
                    !self
                        .coordinator
                        .work
                        .join(format!("control-log-{slot}"))
                        .exists()
                })
                .ok_or(Error::Busy)?;
            let cipher = self.coordinator.control(&dir, slot, &preimage)?;
            let bytes = l::read(&cipher, self.control_limit() as usize)?;
            for i in 0..2 {
                let a = self.coordinator.deposit(&dir, i, 24, 2, &bytes)?;
                let reference =
                    self.coordinator
                        .protect(&dir, i, 0, 2, std::slice::from_ref(&a))?;
                l::need(s.closure[i].sets.last() == Some(&reference))?;
                s.intents[i] = encode_association(&a);
                s.closure[i].members.push(s.intents[i]);
            }
            self.retain_associations(&dir, 24..25)?;
            self.coordinator.stable(&path, &checked(s.encode())?)?;
            s
        };
        let tx = self.coordinator.reconcile(&statement, false)?;
        self.record(&tx)?;
        Ok(tx)
    }
    fn handle(&mut self, op: u8, body: &[u8]) -> Result<Vec<u8>> {
        let mut r = l::Cursor::new(body);
        match op {
            3 => {
                let binding = checked(w::NativeBinding::parse(r.take(201)?))?;
                let descriptor = r.blob(2 * 1024 * 1024)?;
                let n = u64::from_be_bytes(r.array()?) as usize;
                l::need(n <= 4 * 1024 * 1024)?;
                let archive = r.take(n)?;
                r.end()?;
                self.publish(binding, descriptor, archive)?.encode()
            }
            // Recovery staging and owner FENCE are separate operations. The
            // real native caller retains genuine CompletedReplay in memory
            // between them; no Boolean, hash record or provider ACK is a native
            // history-verification token.
            5 => Err(Error::Denied),
            13 => {
                r.end()?;
                self.discover()?;
                self.restored()?;
                let verified = anchor(&self.proof, &self.enrollment, self.coordinator.now()?)?;
                let mut context = verified.native_binding().encode().to_vec();
                context.extend(verified.arrangement_identity());
                context.extend(verified.writer_generation().to_be_bytes());
                context.extend(verified.session());
                context.extend(verified.publication());
                let recovered = self.recovered_path()?;
                self.coordinator
                    .stable(&recovered.join("restore-context"), &context)?;
                self.restore_context = Some(context);
                let mut out = b"PNDRS13D\x01".to_vec();
                l::blob(&mut out, &wire(self.proof.encode())?)?;
                for path in [
                    recovered.join("native-archive"),
                    recovered.join("native-descriptor"),
                    recovered.join("owner-data"),
                ] {
                    path_blob(&mut out, &path)?;
                }
                Ok(out)
            }
            14 => {
                // This owner-local control socket is a trusted sequencing
                // boundary. Context bytes bind the exact retained operation;
                // they are NOT evidence of CompletedReplay. The actual native
                // caller must retain that opaque object before invoking us,
                // and native Authority consumes it independently afterward.
                // The scoped PNDRM13 maintenance API does not proxy this socket
                // or receive the owner RECOVERY capability used below.
                l::need(
                    body.len() == 305
                        && self
                            .restore_context
                            .as_ref()
                            .is_some_and(|context| context.as_slice() == body),
                )?;
                let closure = fence_step(FenceStep::Restore, FenceDomain::Whole, self.restored())?;
                self.fence(closure)?.encode()
            }
            15 => {
                r.end()?;
                self.discover()?;
                let closure = self.restored()?;
                self.fence_impl(closure, true)?;
                wire(self.proof.encode())
            }
            11 => {
                r.end()?;
                self.discover()?;
                wire(self.proof.encode())
            }
            12 => {
                r.end()?;
                self.bootstrap()?;
                Ok(Vec::new())
            }
            16 => {
                let id = r.array::<32>()?;
                r.end()?;
                let actual_a = self.coordinator.get(0, id)?;
                let actual_b = self.coordinator.get(1, id)?;
                let statement = actual_a.statement.clone();
                l::need(
                    checked(statement.identity())? == id
                        && statement.pair == checked(self.coordinator.pair.identity())?
                        && checked(actual_b.statement.encode())? == checked(statement.encode())?
                        && actual_a
                            .records
                            .iter()
                            .any(|record| record.fields().phase == w::PREPARED_A)
                        && actual_b
                            .records
                            .iter()
                            .any(|record| record.fields().phase == w::PREPARED_B),
                )?;
                // This actual B response was already authenticated above. Carry
                // its preparation into A's immutable ABORT request so terminal
                // discovery cannot omit a real per-domain predecessor. The
                // generic legacy recovery path does not add a peer lookup.
                let prepared_b = actual_b
                    .records
                    .iter()
                    .find(|record| record.fields().phase == w::PREPARED_B)
                    .ok_or(Error::IntegrityFailure)?;
                let mask = self.coordinator.pause_mask;
                self.coordinator.pause_mask = 0;
                let result =
                    self.coordinator
                        .reconcile_with_abort_peer(&statement, true, Some(prepared_b));
                self.coordinator.pause_mask = mask;
                let tx = result?;
                let bytes = checked(tx.statement.encode())?;
                let history = aw::HistoryProof {
                    statement: bytes.clone(),
                    records: tx.records.iter().map(|r| r.bytes().to_vec()).collect(),
                };
                let epoch = self.proof.epochs.last_mut().ok_or(Error::Invalid)?;
                if let Some(old) = epoch.history.iter_mut().find(|h| h.statement == bytes) {
                    *old = history;
                } else {
                    epoch.history.push(history);
                }
                let verified = anchor(&self.proof, &self.enrollment, self.coordinator.now()?)?;
                wire(verified.activation_state())?;
                // Retain the issuer's authentic settlement on the actual B
                // actor before returning this complete recovery result. ABORT
                // is terminal DATA and does not require a COMMIT certificate.
                let retained = self.coordinator.call(
                    1,
                    v::RETAIN_TERMINAL,
                    &self.coordinator.services[1].recovery,
                    id,
                    &tx.encode()?,
                )?;
                l::need(retained.is_empty())?;
                self.persist_proof()?;
                tx.encode()
            }
            17 => {
                let intent = v::send_wire::EscapeIntent::parse(body).map_err(|_| Error::Invalid)?;
                let id = intent.identity().map_err(|_| Error::Invalid)?;
                let writer = self.coordinator.services[0]
                    .writer
                    .as_ref()
                    .ok_or(Error::Denied)?;
                self.coordinator.call(0, v::ESCAPE, writer, id, body)
            }
            1 | 2 | 4 | 8 => handle(&mut self.coordinator, op, body),
            _ => Err(Error::Denied),
        }
    }
}
/// Resolve only receipt edges already authenticated by the complete proof.
/// Callers still freshly challenge each selected catalog and ciphertext copy.
pub(super) fn resolved_receipt_data(
    enrollment: &aw::Enrollment,
    proof: &aw::AnchorProof,
    retirements: &[&aw::Translation],
    source_slot: usize,
    original: &[u8; 140],
    current_slot: usize,
    catalog: &c::VerifiedCatalogPrefix,
    metrics: &Metrics,
) -> Result<p::Receipt> {
    let mut reachable = std::collections::BTreeSet::from([(source_slot as u8, *original)]);
    let edges = proof
        .epochs
        .iter()
        .filter_map(|epoch| epoch.transition.as_ref())
        .flat_map(|transition| transition.translation.entries.iter())
        .chain(
            retirements
                .iter()
                .flat_map(|translation| translation.entries.iter()),
        );
    let mut verified_edges = Vec::new();
    for edge in edges {
        let source_pin = p::Pin::new(
            enrollment.network,
            enrollment.domains[edge.source_slot as usize].key,
            metrics,
        )?;
        let destination_pin = p::Pin::new(
            enrollment.network,
            enrollment.domains[edge.target_slot as usize].key,
            metrics,
        )?;
        let source_object = edge
            .source
            .get(170..202)
            .ok_or(Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let destination_object = edge
            .destination
            .get(170..202)
            .ok_or(Error::Invalid)?
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let source = p::Receipt::verify(
            &edge.source,
            &source_pin,
            &enrollment.namespaces[edge.source_slot as usize],
            &source_object,
            metrics,
        );
        let destination = p::Receipt::verify(
            &edge.destination,
            &destination_pin,
            &enrollment.namespaces[edge.target_slot as usize],
            &destination_object,
            metrics,
        );
        if let (Ok(source), Ok(destination)) = (source, destination) {
            let source = encode_association(&a::Association::from_receipt(&source));
            verified_edges.push((
                edge.source_slot,
                source,
                edge.target_slot,
                encode_association(&a::Association::from_receipt(&destination)),
            ));
        }
    }
    // A finite receipt graph handles both the survivor's transition maps
    // and departing-only associations authenticated by complete copy READYs.
    for _ in 0..=2 * aw::MAX_REPLACEMENTS {
        let mut next = reachable.clone();
        for (source_slot, source, target_slot, destination) in &verified_edges {
            if reachable.contains(&(*source_slot, *source)) {
                next.insert((*target_slot, *destination));
            }
        }
        if next == reachable {
            break;
        }
        reachable = next;
    }
    catalog
        .objects()
        .iter()
        .find(|receipt| {
            reachable.contains(&(
                current_slot as u8,
                encode_association(&a::Association::from_receipt(receipt)),
            ))
        })
        .cloned()
        .ok_or(Error::Denied)
}

/// Authenticated finite epoch walk shared with the current replacement adapter.
/// The caller verifies the complete AnchorProof/directory before using its DATA.
pub(super) struct HistoricalTransaction {
    pub(super) epoch: usize,
    pub(super) pair: w::Pair,
    pub(super) transaction: v::Transaction,
    pub(super) native_committed: bool,
}
pub(super) fn proof_history(
    enrollment: &aw::Enrollment,
    proof: &aw::AnchorProof,
) -> Result<Vec<HistoricalTransaction>> {
    let mut pair = wire(aw::Arrangement::genesis(enrollment))?
        .pair(enrollment)
        .map_err(|_| Error::Denied)?;
    let mut floors =
        [m13::pndr_terminal::TerminalFloor::genesis(&pair).map_err(|_| Error::Denied)?; 2];
    let mut out = Vec::new();
    for (epoch_index, epoch) in proof.epochs.iter().enumerate() {
        for history in &epoch.history {
            let statement = checked(w::Statement::parse_for_capacity(
                &history.statement,
                enrollment.capacity,
            ))?;
            let records: Vec<_> = history.records.iter().map(Vec::as_slice).collect();
            let prefix = m13::pndr_terminal::TerminalPrefix::verify(
                &pair,
                statement.clone(),
                floors,
                &records,
            )
            .map_err(|_| Error::Denied)?;
            floors = prefix.ending_floors();
            let native_committed = prefix.committed_native().is_some();
            out.push(HistoricalTransaction {
                epoch: epoch_index,
                pair: pair.clone(),
                transaction: v::Transaction {
                    statement,
                    records: history
                        .records
                        .iter()
                        .map(|raw| checked(w::Record::parse(raw, &pair)))
                        .collect::<Result<Vec<_>>>()?,
                },
                native_committed,
            });
        }
        if let Some(transition) = &epoch.transition {
            pair = wire(transition.intent.new.pair(enrollment))?;
            floors =
                [m13::pndr_terminal::TerminalFloor::genesis(&pair).map_err(|_| Error::Denied)?; 2];
        }
    }
    Ok(out)
}

pub(super) fn archive_bindings_data(
    enrollment: &aw::Enrollment,
    proof: &aw::AnchorProof,
    limit: usize,
) -> Result<Vec<w::NativeBinding>> {
    let mut bindings = vec![enrollment.initial_native.clone()];
    for epoch in &proof.epochs {
        for history in &epoch.history {
            let statement = checked(w::Statement::parse_for_capacity(
                &history.statement,
                enrollment.capacity,
            ))?;
            if statement.kind == w::PUBLISH {
                if let Some(old) = bindings
                    .iter()
                    .find(|old| old.head == statement.native.head)
                {
                    l::need(old == &statement.native)?;
                } else {
                    bindings.push(statement.native);
                }
            }
        }
    }
    l::need(bindings.len() <= limit)?;
    Ok(bindings)
}

fn load(plan: &Path) -> Result<(S13, PathBuf)> {
    s13_path(plan)?;
    let raw = l::read(plan, 16384)?;
    let mut r = l::Cursor::new(&raw);
    r.tag(b"PNDRS13C\x01")?;
    let socket = r.path()?;
    s13_path(&socket)?;
    l::need(socket.as_os_str().len() <= 100)?;
    let work = r.path()?;
    private_dir(&work)?;
    let original = r.path()?;
    let backend = r.path()?;
    let kit = r.path()?;
    let enrollment_executable = executable(&mut r)?;
    let owner = executable(&mut r)?;
    let state = optional(&mut r)?.unwrap_or_else(|| work.join("recovered/owner-data"));
    let clock = r.path()?;
    let roster_path = r.path()?;
    let pause_endpoint = optional(&mut r)?;
    let pause_mask = r.byte()?;
    r.end()?;
    l::need(pause_mask & !31 == 0)?;
    for path in [&original, &backend, &kit, &state, &clock, &roster_path] {
        s13_path(path)?;
    }
    let canonical = work.join("original-enrollment");
    let legacy = work.join("original-legacy-kit");
    let scopes_path = work.join("original-scopes");
    let export = work.join("original-open.plan");
    let mut export_bytes = Zeroizing::new(b"PNDRS13Q\x01".to_vec());
    export_bytes.push(2);
    for path in [&original, &backend, &kit, &canonical, &legacy, &scopes_path] {
        path_blob(&mut export_bytes, path)?;
    }
    if !export.exists() {
        l::write(&export, &export_bytes)?;
    }
    l::need(l::read(&export, 16384)?.as_slice() == export_bytes.as_slice())?;
    capture(
        std::process::Command::new(enrollment_executable).arg(&export),
        &work,
        "original-open",
    )?;
    let enrollment = wire(aw::Enrollment::parse(&l::read(&canonical, 16384)?))?;
    l::need(l::read(&original, 160)?.as_slice() == enrollment.original)?;
    let metrics = Metrics::default();
    let (all_services, discovery, maintenance) =
        scopes(&l::read(&scopes_path, 60000)?, &enrollment, &metrics)?;
    let roster = l::read(&roster_path, directory::MAX_ROSTER_BYTES)?.to_vec();
    let proof = aw::AnchorProof {
        enrollment: enrollment.clone(),
        directory: roster.clone(),
        epochs: vec![aw::EpochProof {
            history: Vec::new(),
            transition: None,
        }],
    };
    l::need(enrollment.capacity == l::s13_capacity(&work))?;
    let verified = historical_anchor(&proof, &enrollment)?;
    let pair = verified.pair().clone();
    let pair_path = work.join("original-pair");
    if !pair_path.exists() {
        l::write(&pair_path, &checked(pair.encode())?)?;
    }
    l::need(l::read(&pair_path, 2048)?.as_slice() == checked(pair.encode())?)?;
    let mut serial = 0;
    while work.join(format!("owner-{serial:04}.plan")).exists() {
        serial += 1;
        l::need(serial <= 256)?;
    }
    let coordinator = Coordinator {
        s13: Some(OwnerContext {
            admission_only: false,
            original_kit: kit.clone(),
            pair_path,
            arrangement: verified.arrangement_identity(),
            admission_pair: checked(pair.identity())?,
            admission: [discovery[0].clone(), discovery[1].clone()],
            retention_until: enrollment.retention_until,
        }),
        pair,
        services: [
            service_copy(&all_services[0]),
            service_copy(&all_services[1]),
        ],
        work,
        original,
        backend,
        kit,
        owner,
        state,
        local: None,
        clock,
        m: metrics,
        serial,
        native_worker: None,
        pause_endpoint,
        pause_mask,
        fault_root: false,
        expiry_subset: false,
        fork_initial: None,
        data_enabled: false,
    };
    let mut s13 = S13 {
        coordinator,
        enrollment,
        discovery,
        maintenance,
        all_services,
        proof,
        directory_floor: roster,
        proof_serial: 0,
        restore_context: None,
        retirement_copies: Vec::new(),
    };
    let mut floor_files = 0;
    for entry in std::fs::read_dir(&s13.coordinator.work).map_err(|_| Error::StorageUnavailable)? {
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            return Err(Error::Invalid);
        };
        if let Some(generation) = name.strip_prefix("directory-floor-") {
            floor_files += 1;
            l::need(floor_files <= 128)?;
            let generation = generation.parse::<u64>().map_err(|_| Error::Invalid)?;
            l::need(name == format!("directory-floor-{generation}"))?;
            let raw = l::read(&entry.path(), directory::MAX_ROSTER_BYTES)?.to_vec();
            l::need(directory_generation(&s13.enrollment, &raw)? == generation)?;
            let known = directory_generation(&s13.enrollment, &s13.directory_floor)?;
            if generation == known {
                l::need(raw == s13.directory_floor)?;
            } else if generation > known {
                s13.directory_floor = raw;
            }
        }
    }
    // File numbers are exact retained identities, never mtimes or a latest path.
    while s13
        .coordinator
        .work
        .join(format!("discovered-proof-{:04}", s13.proof_serial))
        .exists()
    {
        let retained = wire(aw::AnchorProof::parse(&l::read(
            &s13.coordinator
                .work
                .join(format!("discovered-proof-{:04}", s13.proof_serial)),
            aw::MAX_PROOF_BYTES,
        )?))?;
        historical_anchor(&retained, &s13.enrollment)?;
        s13.proof = retained;
        s13.proof_serial += 1;
        l::need(s13.proof_serial <= 128)?;
    }
    s13.discover().map_err(|error| {
        eprintln!("S13_COORDINATOR_INITIAL_DISCOVERY_CLASS={}", error as u8);
        error
    })?;
    Ok((s13, socket))
}
fn connection(s13: &mut S13, stream: &mut UnixStream) -> Result<()> {
    let mut tag = vec![0; QUERY.len()];
    stream
        .read_exact(&mut tag)
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(tag == QUERY)?;
    let mut op = [0];
    let mut length = [0; 8];
    stream
        .read_exact(&mut op)
        .and_then(|_| stream.read_exact(&mut length))
        .map_err(|_| Error::StorageUnavailable)?;
    let n = usize::try_from(u64::from_be_bytes(length)).map_err(|_| Error::Invalid)?;
    l::need(n <= 6 * 1024 * 1024)?;
    let mut body = Zeroizing::new(vec![0; n]);
    stream
        .read_exact(&mut body)
        .map_err(|_| Error::StorageUnavailable)?;
    let result = if op[0] == 2 {
        s13.coordinator.public_current(&body)
    } else {
        s13.handle(op[0], &body)
            .map_err(l::ObservationExchangeError::Fault)
    };
    match &result {
        Err(l::ObservationExchangeError::Fault(error)) => {
            eprintln!(
                "S13_COORDINATOR_OPERATION_FAILED op={} class={}",
                op[0], *error as u8
            );
        }
        Err(l::ObservationExchangeError::Unavailable) => {
            eprintln!("S13_COORDINATOR_OPERATION_UNAVAILABLE op={}", op[0]);
        }
        Ok(_) => {}
    }
    stream
        .write_all(&native_response(result))
        .map_err(|_| Error::PersistenceUncertain)
}
fn serve(mut s13: S13, socket: PathBuf) -> Result<()> {
    use std::os::fd::AsRawFd;
    s13_path(&socket)?;
    pndr_mailbox::private_root(socket.parent().ok_or(Error::Denied)?)?;
    l::need(!socket.exists())?;
    let listener = UnixListener::bind(&socket).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let result = (|| {
        while !STOP.load(Ordering::SeqCst) {
            let (mut stream, _) = match listener.accept() {
                Ok(v) => v,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(std::time::Duration::from_millis(25));
                    continue;
                }
                Err(_) => return Err(Error::StorageUnavailable),
            };
            let mut peer: libc::ucred = unsafe { std::mem::zeroed() };
            let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
            l::need(
                unsafe {
                    libc::getsockopt(
                        stream.as_raw_fd(),
                        libc::SOL_SOCKET,
                        libc::SO_PEERCRED,
                        &mut peer as *mut _ as *mut _,
                        &mut len,
                    )
                } == 0
                    && peer.uid == unsafe { libc::geteuid() },
            )?;
            stream
                .set_read_timeout(Some(std::time::Duration::from_secs(10)))
                .map_err(|_| Error::StorageUnavailable)?;
            stream
                .set_write_timeout(Some(std::time::Duration::from_secs(10)))
                .map_err(|_| Error::StorageUnavailable)?;
            // Malformed connections have no authority. The transport preserves all
            // durable effects and remains available to independent exact retries.
            let _ = connection(&mut s13, &mut stream);
        }
        Ok(())
    })();
    drop(listener);
    std::fs::remove_file(&socket).map_err(|_| Error::StorageUnavailable)?;
    result
}
pub(super) fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S13_COORDINATOR_PANIC")));
    let result = (|| {
        let args: Vec<_> = std::env::args_os().collect();
        l::need(args.len() == 2)?;
        let (s13, socket) = load(Path::new(&args[1]))?;
        serve(s13, socket)
    })();
    if let Err(error) = result {
        eprintln!("S13_COORDINATOR_REFUSED_CLASS={}", error as u8);
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn s21_archive_and_control_bounds_preserve_legacy_refusals() {
        assert_eq!(archive_limit(false, w::Capacity::Legacy), Ok(2));
        assert_eq!(archive_limit(true, w::Capacity::S18LabV1), Ok(3));
        assert!(archive_limit(true, w::Capacity::Legacy).is_err());
        assert!(s13_intent_bound([73; 2], [13; 2], w::Capacity::Legacy).is_err());
        assert!(s13_intent_bound([73; 2], [13; 2], w::Capacity::S18LabV1).is_ok());
        assert!(s13_intent_bound([160; 2], [13; 2], w::Capacity::S18LabV1).is_err());
        assert!(closure_set_room_for_capacity(&[[1; 64]; 32], w::Capacity::S18LabV1).is_err());
    }
    #[test]
    fn retained_protection_references_remove_only_real_catalog_redundancy() -> Result<()> {
        use pndr_mailbox::store::Store;
        use std::os::unix::fs::DirBuilderExt;
        use std::sync::Arc;

        struct Clock;
        impl a::Clock for Clock {
            fn seconds(&self) -> Result<u64> {
                Ok(100)
            }
        }
        // Same explicitly supplied private fixture convention as C12; never use
        // a historical wallet, mutable artifact, or an implicit temporary root.
        let parent = PathBuf::from(std::env::var_os("PNDR_S13_PRIVATE_DIR").ok_or(Error::Invalid)?);
        s13_path(&parent)?;
        pndr_mailbox::private_root(&parent)?;
        let nonce = l::random()?;
        let suffix: String = nonce[..8].iter().map(|b| format!("{b:02x}")).collect();
        let root = parent.join(format!("protection-references-{suffix}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        let clock = root.join("clock");
        l::write(&clock, &100u64.to_be_bytes())?;
        let domain =
            l::provision_s13_domain(&root.join("provider"), l::random()?, l::random()?, &clock)?;
        let metrics = Arc::new(Metrics::default());
        let store = Store::open_with_clock(&domain.root, metrics.clone(), Arc::new(Clock))?;
        let reserve = domain
            .permissions
            .iter()
            .find(|cap| cap.fields().right == 1)
            .ok_or(Error::Invalid)?;
        let protect = domain
            .permissions
            .iter()
            .find(|cap| cap.fields().right == 2 && cap.fields().stage == reserve.fields().stage)
            .ok_or(Error::Invalid)?;
        let call = |operation, capability: &a::Permission, query, body: &[u8]| -> Result<Vec<u8>> {
            let raw = a::request(operation, capability, query, body)?;
            let header = a::Header10::parse(
                raw.len() - 4,
                &raw[4..4 + a::HEADER],
                &store.pin(),
                &metrics,
            )?;
            store.handle10(&header, &raw[4 + a::HEADER..])
        };
        let put = |byte| -> Result<[u8; 140]> {
            let object = l::random()?;
            let bytes = [byte];
            let mut body = call(
                1,
                reserve,
                object,
                &a::reserve_body(object, 1, p::hash(&bytes, &metrics), 140),
            )?;
            body.extend(bytes);
            let receipt = p::Receipt::verify(
                &call(2, reserve, object, &body)?,
                &domain.enrollment.pin,
                &domain.enrollment.namespace,
                &object,
                &metrics,
            )?;
            receipt.verify_bytes(&bytes, &metrics)?;
            Ok(encode_association(&a::Association::from_receipt(&receipt)))
        };
        let protect_one = |member: &[u8; 140], request: u8, until: u64| -> Result<[u8; 64]> {
            let mut query = [0; 32];
            query[31] = request;
            call(
                3,
                protect,
                query,
                &a::protect_body(until, &[decode_association(member)?])?,
            )?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&protect.fields().grant);
            reference[32..].copy_from_slice(&query);
            Ok(reference)
        };
        let prefix = || -> Result<c::VerifiedCatalogPrefix> {
            let enrollment = &domain.catalog;
            let catalog_call = |operation, query, body: &[u8]| -> Result<Vec<u8>> {
                let raw = c::request(operation, enrollment.discover(), query, body)?;
                let header = c::Header11::parse(
                    raw.len() - 4,
                    &raw[4..4 + c::HEADER],
                    &store.pin(),
                    &metrics,
                )?;
                store.handle11(&header, &raw[4 + c::HEADER..])
            };
            let query = l::random()?;
            let raw = catalog_call(1, query, &[])?;
            let head = c::Head::verify(&raw, enrollment, &query, &metrics)?;
            let mut verifier = c::Verifier::begin(enrollment.clone(), &raw, query, None, &metrics)
                .map_err(|_| Error::Invalid)?;
            let mut offset = 0;
            while offset < head.count() {
                let query = l::random()?;
                let limit = enrollment.discover().max_page();
                verifier
                    .accept(
                        &catalog_call(2, query, &c::page_body(&head, offset, limit))?,
                        query,
                        limit,
                        &metrics,
                    )
                    .map_err(|_| Error::Invalid)?;
                offset = (offset + u64::from(limit)).min(head.count());
            }
            verifier.finish().map_err(|_| Error::Invalid)
        };
        let metadata = |prefix: &c::VerifiedCatalogPrefix| {
            (
                prefix.count(),
                prefix.tail(),
                prefix
                    .objects()
                    .iter()
                    .map(|row| row.bytes().to_vec())
                    .collect::<Vec<_>>(),
                prefix
                    .retained_sets()
                    .iter()
                    .map(|row| row.bytes().to_vec())
                    .collect::<Vec<_>>(),
            )
        };

        let member = put(7)?;
        for request in 1..=12 {
            protect_one(&member, request, 1000)?;
        }
        let catalog = prefix()?;
        assert_eq!(catalog.objects().len(), 1);
        assert_eq!(catalog.retained_sets().len(), 12);
        let before_metadata = metadata(&catalog);
        let before_counts = store.audit()?;
        let before_metrics = metrics.snapshot_s12();
        let (sets, covered) = retained_closure_references(&catalog, &[member], || Ok(100))?;
        // Baseline extraction returns12: this is the required pre-fix failure.
        assert_eq!(closure_set_room(&sets), Ok(()));
        assert_eq!(sets.len(), 1);
        assert_eq!(covered, std::collections::BTreeSet::from([member]));
        let expected = catalog
            .retained_sets()
            .iter()
            .map(|row| {
                let fields = row.fields();
                let mut reference = [0; 64];
                reference[..32].copy_from_slice(&fields.original_grant);
                reference[32..].copy_from_slice(&fields.original_request);
                reference
            })
            .min()
            .ok_or(Error::Invalid)?;
        assert!(sets == vec![expected]);
        assert!(metrics.snapshot_s12() == before_metrics);
        assert!(store.audit()? == before_counts);
        assert!(metadata(&prefix()?) == before_metadata);
        assert_eq!(catalog.retained_sets().len(), 12);

        let mut members = vec![member];
        for (index, byte) in (8..19).enumerate() {
            let member = put(byte)?;
            protect_one(&member, 13 + index as u8, 1000)?;
            members.push(member);
        }
        let catalog = prefix()?;
        assert_eq!(catalog.objects().len(), 12);
        assert_eq!(catalog.retained_sets().len(), 23);
        let before_metadata = metadata(&catalog);
        let before_counts = store.audit()?;
        let before_metrics = metrics.snapshot_s12();
        let (sets, covered) = retained_closure_references(&catalog, &members, || Ok(100))?;
        assert_eq!(sets.len(), w::MAX_SETS);
        assert!(
            covered
                == members
                    .iter()
                    .copied()
                    .collect::<std::collections::BTreeSet<_>>()
        );
        assert_eq!(closure_set_room(&sets), Err(Error::Invalid));
        // Outside-closure and expired references never enter the chosen cover.
        let (subset, covered) = retained_closure_references(&catalog, &[member], || Ok(100))?;
        assert_eq!(subset.len(), 1);
        assert_eq!(covered, std::collections::BTreeSet::from([member]));
        let (expired, covered) = retained_closure_references(&catalog, &members, || Ok(1000))?;
        assert!(expired.is_empty() && covered.is_empty());
        assert!(matches!(
            retained_closure_references(&catalog, &members, || Err(Error::StorageUnavailable)),
            Err(Error::StorageUnavailable)
        ));
        assert!(metrics.snapshot_s12() == before_metrics);
        assert!(store.audit()? == before_counts);
        assert!(metadata(&prefix()?) == before_metadata);
        // Legal policy terms are now+drain=120 and max_funded_until=1000:
        // unchanged laboratory drain20, now100, admission cutoff200. Requests
        // 24 then25 share the same sponsor, forcing canonical short-before-long.
        let horizon_member = put(31)?;
        let short = protect_one(&horizon_member, 24, 120)?;
        let long = protect_one(&horizon_member, 25, 1000)?;
        assert!(short < long);
        let catalog = prefix()?;
        assert_eq!(catalog.objects().len(), 13);
        assert_eq!(catalog.retained_sets().len(), 25);
        let horizon_sets = catalog
            .retained_sets()
            .iter()
            .filter(|row| {
                row.fields()
                    .members
                    .iter()
                    .any(|association| encode_association(association) == horizon_member)
            })
            .collect::<Vec<_>>();
        assert_eq!(horizon_sets.len(), 2);
        assert_eq!(horizon_sets[0].fields().until, 120);
        assert_eq!(horizon_sets[1].fields().until, 1000);
        let before_metadata = metadata(&catalog);
        let before_counts = store.audit()?;
        let before_metrics = metrics.snapshot_s12();
        for now in [100, 120, 999] {
            let (sets, covered) =
                retained_closure_references(&catalog, &[horizon_member], || Ok(now))?;
            closure_set_room(&sets)?;
            assert_eq!(sets.len(), 1);
            assert!(sets[0] == long);
            assert_eq!(covered, std::collections::BTreeSet::from([horizon_member]));
        }
        assert!(metrics.snapshot_s12() == before_metrics);
        assert!(store.audit()? == before_counts);
        assert!(metadata(&prefix()?) == before_metadata);
        assert_eq!(catalog.retained_sets().len(), 25);
        Ok(())
    }
    #[test]
    fn retained_protection_references_fit_authentic_late_two_set_cover() -> Result<()> {
        use pndr_mailbox::store::Store;
        use std::os::unix::fs::DirBuilderExt;
        use std::sync::Arc;

        struct Clock;
        impl a::Clock for Clock {
            fn seconds(&self) -> Result<u64> {
                Ok(100)
            }
        }
        // Same explicitly supplied private fixture convention as C12; never use
        // a historical wallet, mutable artifact, or an implicit temporary root.
        let parent = PathBuf::from(std::env::var_os("PNDR_S13_PRIVATE_DIR").ok_or(Error::Invalid)?);
        s13_path(&parent)?;
        pndr_mailbox::private_root(&parent)?;
        let nonce = l::random()?;
        let suffix: String = nonce[..8].iter().map(|b| format!("{b:02x}")).collect();
        let root = parent.join(format!("protection-late-cover-{suffix}"));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        let clock = root.join("clock");
        l::write(&clock, &100u64.to_be_bytes())?;
        let domain =
            l::provision_s13_domain(&root.join("provider"), l::random()?, l::random()?, &clock)?;
        let metrics = Arc::new(Metrics::default());
        let store = Store::open_with_clock(&domain.root, metrics.clone(), Arc::new(Clock))?;
        let reserve = domain
            .permissions
            .iter()
            .find(|cap| cap.fields().right == 1)
            .ok_or(Error::Invalid)?;
        let protect = domain
            .permissions
            .iter()
            .find(|cap| cap.fields().right == 2 && cap.fields().stage == reserve.fields().stage)
            .ok_or(Error::Invalid)?;
        let call = |operation, capability: &a::Permission, query, body: &[u8]| -> Result<Vec<u8>> {
            let raw = a::request(operation, capability, query, body)?;
            let header = a::Header10::parse(
                raw.len() - 4,
                &raw[4..4 + a::HEADER],
                &store.pin(),
                &metrics,
            )?;
            store.handle10(&header, &raw[4 + a::HEADER..])
        };
        let put = |byte| -> Result<[u8; 140]> {
            let mut object = [0; 32];
            object[30] = 1;
            object[31] = byte;
            let bytes = [byte];
            let mut body = call(
                1,
                reserve,
                object,
                &a::reserve_body(object, 1, p::hash(&bytes, &metrics), 140),
            )?;
            body.extend(bytes);
            let receipt = p::Receipt::verify(
                &call(2, reserve, object, &body)?,
                &domain.enrollment.pin,
                &domain.enrollment.namespace,
                &object,
                &metrics,
            )?;
            receipt.verify_bytes(&bytes, &metrics)?;
            Ok(encode_association(&a::Association::from_receipt(&receipt)))
        };
        let protect_members = |members: &[[u8; 140]], request: u8| -> Result<[u8; 64]> {
            let mut query = [0; 32];
            query[31] = request;
            let mut associations = members
                .iter()
                .map(decode_association)
                .collect::<Result<Vec<_>>>()?;
            associations.sort_by_key(|member| member.object);
            call(3, protect, query, &a::protect_body(1000, &associations)?)?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&protect.fields().grant);
            reference[32..].copy_from_slice(&query);
            Ok(reference)
        };
        let prefix = || -> Result<c::VerifiedCatalogPrefix> {
            let enrollment = &domain.catalog;
            let catalog_call = |operation, query, body: &[u8]| -> Result<Vec<u8>> {
                let raw = c::request(operation, enrollment.discover(), query, body)?;
                let header = c::Header11::parse(
                    raw.len() - 4,
                    &raw[4..4 + c::HEADER],
                    &store.pin(),
                    &metrics,
                )?;
                store.handle11(&header, &raw[4 + c::HEADER..])
            };
            let query = l::random()?;
            let raw = catalog_call(1, query, &[])?;
            let head = c::Head::verify(&raw, enrollment, &query, &metrics)?;
            let mut verifier = c::Verifier::begin(enrollment.clone(), &raw, query, None, &metrics)
                .map_err(|_| Error::Invalid)?;
            let mut offset = 0;
            while offset < head.count() {
                let query = l::random()?;
                let limit = enrollment.discover().max_page();
                verifier
                    .accept(
                        &catalog_call(2, query, &c::page_body(&head, offset, limit))?,
                        query,
                        limit,
                        &metrics,
                    )
                    .map_err(|_| Error::Invalid)?;
                offset = (offset + u64::from(limit)).min(head.count());
            }
            verifier.finish().map_err(|_| Error::Invalid)
        };
        let metadata = |prefix: &c::VerifiedCatalogPrefix| {
            (
                prefix.count(),
                prefix.tail(),
                prefix
                    .objects()
                    .iter()
                    .map(|row| row.bytes().to_vec())
                    .collect::<Vec<_>>(),
                prefix
                    .retained_sets()
                    .iter()
                    .map(|row| row.bytes().to_vec())
                    .collect::<Vec<_>>(),
            )
        };

        // One authentic sponsor fixes canonical ordering independently of keys:
        // early requests1..12 are singletons; later13/14 cover8+4 same members.
        let mut members = Vec::new();
        let mut singletons = Vec::new();
        for ordinal in 1..=12 {
            let member = put(ordinal)?;
            singletons.push(protect_members(&[member], ordinal)?);
            members.push(member);
        }
        let two_cover = [
            protect_members(&members[..8], 13)?,
            protect_members(&members[8..], 14)?,
        ];
        assert!(singletons.iter().all(|reference| *reference < two_cover[0]));
        let catalog = prefix()?;
        assert_eq!(catalog.objects().len(), 12);
        assert_eq!(catalog.retained_sets().len(), 14);
        assert_eq!(catalog.count(), 26);
        let reference = |protected: &a::Protected| {
            let fields = protected.fields();
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&fields.original_grant);
            reference[32..].copy_from_slice(&fields.original_request);
            reference
        };
        let required = members
            .iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>();
        let mut authentic_two_coverage = std::collections::BTreeSet::new();
        for expected in two_cover {
            let protected = catalog
                .retained_sets()
                .iter()
                .find(|protected| reference(protected) == expected)
                .ok_or(Error::Invalid)?;
            protected.current_at(100)?;
            assert_eq!(protected.fields().until, 1000);
            for member in &protected.fields().members {
                let member = encode_association(member);
                assert!(required.contains(&member));
                authentic_two_coverage.insert(member);
            }
        }
        assert!(authentic_two_coverage == required);
        assert_eq!(closure_set_room(&two_cover), Ok(()));

        let before_metadata = metadata(&catalog);
        let before_counts = store.audit()?;
        let before_metrics = metrics.snapshot_s12();
        let (selected, covered) = retained_closure_references(&catalog, &members, || Ok(100))?;
        assert!(covered == required);
        assert!(metrics.snapshot_s12() == before_metrics);
        assert!(store.audit()? == before_counts);
        assert!(metadata(&prefix()?) == before_metadata);
        // Baseline reverse deletion removes both later large protections,
        // retains12 singleton references, and fails exactly this slot assertion.
        assert_eq!(closure_set_room(&selected), Ok(()));
        let mut selected_coverage = std::collections::BTreeSet::new();
        for selected in selected {
            let protected = catalog
                .retained_sets()
                .iter()
                .find(|protected| reference(protected) == selected)
                .ok_or(Error::Invalid)?;
            protected.current_at(100)?;
            assert_eq!(protected.fields().until, 1000);
            for member in &protected.fields().members {
                let member = encode_association(member);
                assert!(required.contains(&member));
                selected_coverage.insert(member);
            }
        }
        assert!(selected_coverage == required);
        Ok(())
    }
    #[test]
    fn owner_fence_diagnostic_preserves_results_and_exports_only_closed_classes() {
        struct Sentinel {
            private_payload: &'static str,
        }
        const PRIVATE: &str = "synthetic-owner-fence-private-sentinel";
        let mut output = Vec::new();
        let value = fence_result(
            &mut output,
            FenceStep::Restore,
            FenceDomain::Whole,
            Ok(Sentinel {
                private_payload: PRIVATE,
            }),
        )
        .unwrap_or_else(|_| panic!("success result changed"));
        assert_eq!(value.private_payload, PRIVATE);
        assert!(output.is_empty());
        let refused = fence_result::<Sentinel>(
            &mut output,
            FenceStep::Grant,
            FenceDomain::A,
            Err(Error::Denied),
        );
        assert!(matches!(refused, Err(Error::Denied)));
        assert_eq!(output, b"S13_OWNER_FENCE_FAILURE step=6 domain=1 class=1\n");
        output.clear();
        let unexpected = fence_result::<Sentinel>(
            &mut output,
            FenceStep::Catalog,
            FenceDomain::from_index(usize::MAX),
            Err(Error::IntegrityFailure),
        );
        assert!(matches!(unexpected, Err(Error::IntegrityFailure)));
        assert_eq!(output, b"S13_OWNER_FENCE_FAILURE step=5 domain=3 class=6\n");
        assert!(
            !output
                .windows(PRIVATE.len())
                .any(|bytes| bytes == PRIVATE.as_bytes())
        );
        output.clear();
        let bounds = fence_result::<Sentinel>(
            &mut output,
            FenceStep::Bounds,
            FenceDomain::B,
            Err(Error::Invalid),
        );
        assert!(matches!(bounds, Err(Error::Invalid)));
        assert_eq!(
            output,
            b"S13_OWNER_FENCE_FAILURE step=17 domain=2 class=2\n"
        );
        assert!(
            !output
                .windows(PRIVATE.len())
                .any(|bytes| bytes == PRIVATE.as_bytes())
        );
        struct BrokenWriter;
        impl Write for BrokenWriter {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        assert!(matches!(
            fence_result::<Sentinel>(
                &mut BrokenWriter,
                FenceStep::Protect,
                FenceDomain::B,
                Err(Error::PersistenceUncertain),
            ),
            Err(Error::PersistenceUncertain),
        ));
    }
    #[test]
    fn s13_plan_and_paths_do_not_accept_legacy_or_cross_attempt_inputs() {
        let mut r = l::Cursor::new(b"PNDRS12C\x01");
        assert!(r.tag(b"PNDRS13C\x01").is_err());
        assert!(s13_path(Path::new(l::PRIVATE)).is_err());
        assert!(s13_path(Path::new("/tmp/private")).is_err());
        assert!(s13_path(Path::new(l::PRIVATE_S13).join("owner-01/../lost").as_path()).is_err());
        assert!(s13_path(Path::new(l::PRIVATE_S13).join("owner-01/plan").as_path()).is_ok());
    }
}
