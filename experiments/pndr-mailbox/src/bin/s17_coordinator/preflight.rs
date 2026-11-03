//! Closed, non-authorizing diagnostics. No request, grant, object or path data.
use super::*;
#[derive(Clone, Copy, Debug)]
pub(in super::super) enum Stage {
    RoutedCapacity,
    RoutedNativeInventory,
    WorkflowHeader,
    WorkflowBudget,
    WorkflowOwnerKeyBinding,
    WorkflowClock,
    WorkflowSenderCatalog(usize),
    WorkflowRecipientCatalog(usize),
    WorkflowRetainedStages(usize),
    WorkflowRecipientOutputs(usize),
    WorkflowSenderOutputs(usize),
    WorkflowObserve(usize),
    WorkflowSnapshot(usize),
    WorkflowSenderPolicy(usize),
    WorkflowRecipientPolicy(usize),
    WorkflowProjectSender(usize),
    WorkflowProjectRecipient(usize),
    ProjectionQuota,
    ProjectionPut,
    ProjectionSponsor,
    ProjectionArchive,
    ProjectionFunding,
    ParentInitial,
    ParentRechecked,
    ControlLength,
    ClosureBound,
    CatalogHead,
    CatalogPage,
    SlotReuseRead,
    SlotSelect,
    ProposeSets,
    MissingCount,
    SchedulePreflight,
}
#[derive(Clone, Copy, Debug)]
pub(in super::super) enum Reason {
    OutputCount,
    CompletionMode,
    PolicyCapacity,
    PolicyAccount,
    PolicyIdentity,
    ClockPositive,
    AdmissionWindow,
    MonetaryAdmissionWindow,
    FundedAfterNow,
    FundedHorizon,
    DrainHorizon,
    StageObjects,
    StageBytes,
    StageLifetime,
    CompletionRecords,
    CompletionObjects,
    CompletionBytes,
    PutScopeCount,
    S26Mode,
    LocalProfile,
    RetainedProfile,
    ReadGrant,
    PriorRenewal,
    PriorGrantAssociation,
    PutGrant,
    SlotObject,
    SlotCount,
    SlotBytes,
    ProtectedSets,
    ProtectedMembers,
    ProtectedBytes,
    LifetimeReservations,
    ReadObjects,
    ReadBytes,
    CatalogEvents,
    ChargePrepaid,
    Propagated,
    InvalidInput,
    ReceiptCountOverflow,
    ReceiptBytesOverflow,
    ArchiveBytesOverflow,
    NoEligibleWholeArchive,
    MissingCountOverflow,
}
thread_local! { static ACTIVE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) }; }
pub(in super::super) struct Scope(bool);
impl Scope {
    pub(in super::super) fn enter() -> Self {
        Self(ACTIVE.with(|v| v.replace(true)))
    }
}
impl Drop for Scope {
    fn drop(&mut self) {
        ACTIVE.with(|v| v.set(self.0));
    }
}
pub(in super::super) fn failure(stage: Stage, reason: Reason, error: Error) -> Error {
    // Error is a closed unit enum; never format arbitrary source errors.
    if ACTIVE.with(|v| v.get()) {
        eprintln!("S23_PREFLIGHT stage={stage:?} reason={reason:?} class={error:?}");
    }
    error
}
pub(in super::super) fn at<T>(stage: Stage, action: impl FnOnce() -> Result<T>) -> Result<T> {
    action().map_err(|e| {
        failure(
            stage,
            if e == Error::Invalid {
                Reason::InvalidInput
            } else {
                Reason::Propagated
            },
            e,
        )
    })
}
pub(in super::super) fn slot(
    slot: usize,
    requested: (u64, u64),
    used: (u64, u64),
    reserved: (u64, u64),
    limits: (u64, u64, u32),
    eligible: (bool, bool, bool),
) {
    if ACTIVE.with(|v| v.get()) {
        eprintln!(
            "S23_SLOT slot={slot} requested_objects={} requested_bytes={} lifetime_objects={} lifetime_bytes={} control_objects={} control_bytes={} max_objects={} max_bytes={} max_object={} object_fit={} count_fit={} bytes_fit={} outstanding=UNKNOWN",
            requested.0,
            requested.1,
            used.0,
            used.1,
            reserved.0,
            reserved.1,
            limits.0,
            limits.1,
            limits.2,
            eligible.0,
            eligible.1,
            eligible.2
        );
    }
}

const S25_CAPACITY: &[u8] = b"PNDRS25CAP\x01";
const S25_CAPACITY_RESULT: &[u8] = b"PNDRS25CAPR\x01";

fn quota(ok: bool) -> Result<()> {
    if ok { Ok(()) } else { Err(Error::Busy) }
}
// Identity annotation: each original operand is evaluated once in its original
// short-circuit position. Only the existing scoped failure logger observes false.
fn quota_condition(reason: Reason, ok: bool) -> bool {
    if !ok {
        failure(Stage::ProjectionQuota, reason, Error::Busy);
    }
    ok
}
fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(Error::Busy)
}

fn sponsor<'a>(
    permissions: &'a [a::Permission],
    grant: &p::Grant,
    enrollment: &c::Enrollment,
) -> Result<&'a a::Permission> {
    let matching = |right| {
        permissions.iter().find(|permission| {
            let f = permission.fields();
            f.right == right
                && f.stage == grant.id
                && f.namespace == *enrollment.namespace()
                && f.account == *enrollment.account()
                && f.policy == *enrollment.policy()
                && f.generation == grant.generation
        })
    };
    matching(1).ok_or(Error::Busy)?;
    matching(2).ok_or(Error::Busy)
}

/// The initial S25 coordinator exclusively owns fresh isolated capabilities.
/// Refuse this prospective check after any local publication/upload attempt:
/// materialization catalogs alone cannot disclose unreceipted reservations.
/// No database, seed, provider ledger or service credential is read here.
pub(super) fn s25_workflow(driver: &Driver, body: &[u8]) -> Result<Vec<u8>> {
    workflow(driver, body, false)
}
pub(super) fn s26_workflow(driver: &Driver, body: &[u8]) -> Result<Vec<u8>> {
    workflow(driver, body, true)
}
fn workflow(driver: &Driver, body: &[u8], s26: bool) -> Result<Vec<u8>> {
    quota(
        (if s26 {
            super::s26::j5(&driver.sender.work)
        } else {
            l::is_s25_path(&driver.sender.work)
        }) && driver.sender.pair.capacity == w::Capacity::S18LabV1
            && driver.recipient.pair.capacity == w::Capacity::S18LabV1
            && !driver.s25_j6_worker_selected()?
            && driver.publication_serial == 0
            && driver.native_copies.is_empty()
            && (s26 || driver.upload.is_none())
            && driver.native_upload.iter().all(|upload| {
                upload.members.is_empty() && upload.sets.is_empty() && upload.receipts.is_empty()
            }),
    )?;
    for work in [&driver.sender.work, &driver.recipient.work] {
        quota(
            s26 || !work
                .join("admitted-delivery")
                .try_exists()
                .map_err(|_| Error::StorageUnavailable)?,
        )?;
    }
    // A failed native publication can leave no committed copy while retaining
    // uncertain reservations. Its first immutable work directory is enough to
    // refuse this fresh-only projection; never infer zero from missing ACKs.
    quota(
        !driver
            .sender
            .work
            .join("native-1")
            .try_exists()
            .map_err(|_| Error::StorageUnavailable)?,
    )?;
    let mut request = l::Cursor::new(body);
    request.tag(S25_CAPACITY)?;
    let snapshots = usize::from(request.byte()?);
    let recipient_key = u32::from_be_bytes(request.array()?);
    let sender_key = u32::from_be_bytes(request.array()?);
    let until = u64::from_be_bytes(request.array()?);
    let reserve = u64::from_be_bytes(request.array()?);
    request.end()?;
    quota(
        (1..=6).contains(&snapshots)
            && recipient_key > 0
            && recipient_key <= 65536
            && sender_key > 0
            && sender_key <= 65536
            && reserve >= 32768,
    )?;
    let now = driver.sender.now()?;
    let mut response = S25_CAPACITY_RESULT.to_vec();
    response.extend(checked(driver.sender.pair.identity())?);
    response.extend(now.to_be_bytes());
    response.extend(until.to_be_bytes());
    response.push(snapshots as u8);
    for domain in 0..2 {
        let sender = &driver.sender.services[domain];
        let sender_prefix = driver.sender.catalog(domain)?;
        quota(
            (if s26 {
                sender_prefix.objects().is_empty() && sender_prefix.retained_sets().is_empty()
            } else {
                sender_prefix.count() == 0
                    && sender_prefix.objects().is_empty()
                    && sender_prefix.retained_sets().is_empty()
            }) && sender_prefix.renewal_count() == 0,
        )?;
        let root = driver
            .sender
            .work
            .parent()
            .ok_or(Error::Denied)?
            .join(if domain == 0 { "sa" } else { "sb" });
        let policy = l::original_funding_policy(&root, &sender.catalog)?;
        let report = project_mode(
            &sender.catalog,
            &sender.puts,
            &sender.funded,
            &sender_prefix,
            &policy,
            now,
            until,
            reserve,
            snapshots,
            sender_key,
            true,
            driver.native_stream_limit()?,
            false,
            false,
            false,
            &driver.sender.m,
        )?;
        for value in report {
            response.extend(value.to_be_bytes());
        }

        let recipient = &driver.recipient.services[domain];
        let recipient_prefix = driver.recipient.catalog(domain)?;
        quota(
            (if s26 {
                recipient_prefix.objects().len() == 1
                    && recipient_prefix.objects()[0].fields().length == recipient_key
            } else {
                recipient_prefix.count() == 0
                    && recipient_prefix.objects().is_empty()
                    && recipient_prefix.retained_sets().is_empty()
            }) && recipient_prefix.renewal_count() == 0,
        )?;
        let root = driver
            .sender
            .work
            .parent()
            .ok_or(Error::Denied)?
            .join(if domain == 0 { "ra" } else { "rb" });
        let policy = l::original_funding_policy(&root, &recipient.catalog)?;
        let permissions = [recipient.stage.clone(), recipient.sponsor.clone()];
        let report = project_mode(
            &recipient.catalog,
            std::slice::from_ref(&recipient.put),
            &permissions,
            &recipient_prefix,
            &policy,
            now,
            until,
            reserve,
            snapshots,
            recipient_key,
            false,
            driver.native_stream_limit()?,
            false,
            s26,
            false,
            &driver.recipient.m,
        )?;
        for value in report {
            response.extend(value.to_be_bytes());
        }
    }
    Ok(response)
}

/// Signed original configuration and capabilities supply every limit. Planned
/// lengths are conservative allocation DATA, never synthetic signed receipts.
fn project(
    enrollment: &c::Enrollment,
    puts: &[p::Capability],
    permissions: &[a::Permission],
    prefix: &c::VerifiedCatalogPrefix,
    policy: &a::Policy,
    now: u64,
    until: u64,
    reserve: u64,
    snapshots: usize,
    key_length: u32,
    sender: bool,
    sealed_stream_limit: u32,
    retained: bool,
    metrics: &Metrics,
) -> Result<[u64; 6]> {
    project_mode(
        enrollment,
        puts,
        permissions,
        prefix,
        policy,
        now,
        until,
        reserve,
        snapshots,
        key_length,
        sender,
        sealed_stream_limit,
        retained,
        false,
        false,
        metrics,
    )
}

/// Reuse only the distinct, actually materialized and currently protected
/// delivery objects in this exact original namespace. Ciphertext stays opaque.
pub(super) fn completed_outputs(
    prefix: &c::VerifiedCatalogPrefix,
    put: &p::Capability,
    digests: &[p::Id],
    key_length: u32,
    now: u64,
    until: u64,
    recipient_only: bool,
) -> Result<()> {
    quota(
        put.grant().capacity.is_extended_local()
            && put.grant().right == 1
            && key_length > 0
            && key_length <= 65536
            && until > now
            && (1..=8).contains(&digests.len())
            && (!recipient_only || prefix.objects().len() == digests.len()),
    )?;
    let lengths = std::iter::once(key_length)
        .chain(std::iter::repeat_n(2048, digests.len() - 1))
        .collect::<Vec<_>>();
    let mut selected = std::collections::BTreeSet::new();
    for index in 0..digests.len() {
        let matches = prefix
            .objects()
            .iter()
            .filter(|r| r.fields().digest == digests[index] && r.fields().length == lengths[index])
            .collect::<Vec<_>>();
        quota(matches.len() == 1)?;
        let receipt = matches[0];
        let fields = receipt.fields();
        quota(
            fields.put_grant == put.grant().id
                && fields.generation == put.grant().generation
                && fields.namespace == put.grant().namespace
                && selected.insert(fields.object),
        )?;
        let member = a::Association::from_receipt(receipt);
        quota(prefix.retained_sets().iter().any(|set| {
            set.current_at(now).is_ok()
                && set.fields().until >= until
                && set.fields().members.contains(&member)
        }))?;
    }
    Ok(())
}
pub(super) fn fresh_recipient_with_history(
    prefix: &c::VerifiedCatalogPrefix,
    digest: p::Id,
    length: u32,
) -> Result<()> {
    let matches = prefix
        .objects()
        .iter()
        .filter(|receipt| receipt.fields().digest == digest)
        .collect::<Vec<_>>();
    l::need(matches.len() == 1 && matches[0].fields().length == length)
}

pub(super) fn fresh_current_recipient(
    prefix: &c::VerifiedCatalogPrefix,
    digest: p::Id,
    length: u32,
) -> Result<()> {
    l::need(
        prefix.objects().len() == 1
            && prefix.objects()[0].fields().digest == digest
            && prefix.objects()[0].fields().length == length,
    )
}
pub(super) fn project_mode(
    enrollment: &c::Enrollment,
    puts: &[p::Capability],
    permissions: &[a::Permission],
    prefix: &c::VerifiedCatalogPrefix,
    policy: &a::Policy,
    now: u64,
    until: u64,
    reserve: u64,
    snapshots: usize,
    key_length: u32,
    sender: bool,
    sealed_stream_limit: u32,
    retained: bool,
    s26: bool,
    current_local: bool,
    metrics: &Metrics,
) -> Result<[u64; 6]> {
    project_mode_inner(
        enrollment,
        puts,
        permissions,
        prefix,
        policy,
        now,
        until,
        reserve,
        snapshots,
        key_length,
        sender,
        sealed_stream_limit,
        retained,
        s26,
        current_local,
        false,
        1,
        metrics,
    )
}
pub(super) fn project_completion(
    enrollment: &c::Enrollment,
    puts: &[p::Capability],
    permissions: &[a::Permission],
    prefix: &c::VerifiedCatalogPrefix,
    policy: &a::Policy,
    now: u64,
    until: u64,
    reserve: u64,
    snapshots: usize,
    key_length: u32,
    sender: bool,
    sealed_stream_limit: u32,
    metrics: &Metrics,
) -> Result<[u64; 6]> {
    project_mode_inner(
        enrollment,
        puts,
        permissions,
        prefix,
        policy,
        now,
        until,
        reserve,
        snapshots,
        key_length,
        sender,
        sealed_stream_limit,
        false,
        false,
        true,
        true,
        1,
        metrics,
    )
}
pub(super) fn project_current(
    enrollment: &c::Enrollment,
    puts: &[p::Capability],
    permissions: &[a::Permission],
    prefix: &c::VerifiedCatalogPrefix,
    policy: &a::Policy,
    now: u64,
    until: u64,
    reserve: u64,
    snapshots: usize,
    key_length: u32,
    sender: bool,
    sealed_stream_limit: u32,
    completion: bool,
    note_count: usize,
    metrics: &Metrics,
) -> Result<[u64; 6]> {
    project_mode_inner(
        enrollment,
        puts,
        permissions,
        prefix,
        policy,
        now,
        until,
        reserve,
        snapshots,
        key_length,
        sender,
        sealed_stream_limit,
        false,
        false,
        true,
        completion,
        note_count,
        metrics,
    )
}
fn project_mode_inner(
    enrollment: &c::Enrollment,
    puts: &[p::Capability],
    permissions: &[a::Permission],
    prefix: &c::VerifiedCatalogPrefix,
    policy: &a::Policy,
    now: u64,
    until: u64,
    reserve: u64,
    snapshots: usize,
    key_length: u32,
    sender: bool,
    sealed_stream_limit: u32,
    retained: bool,
    s26: bool,
    current_local: bool,
    completion: bool,
    note_count: usize,
    metrics: &Metrics,
) -> Result<[u64; 6]> {
    quota(quota_condition(Reason::OutputCount, note_count <= 7))?;
    quota(quota_condition(
        Reason::CompletionMode,
        !completion || (current_local && !retained && !s26 && policy.capacity.is_extended_local()),
    ))?;
    quota(
        quota_condition(
            Reason::PolicyCapacity,
            (policy.capacity == w::Capacity::S18LabV1
                || (current_local && policy.capacity.is_extended_local())),
        ) && quota_condition(
            Reason::PolicyAccount,
            policy.account == *enrollment.account(),
        ) && quota_condition(Reason::PolicyIdentity, policy.id == *enrollment.policy())
            && quota_condition(Reason::ClockPositive, now > 0)
            && quota_condition(Reason::AdmissionWindow, now < policy.new_admission_until)
            && quota_condition(
                Reason::MonetaryAdmissionWindow,
                (!policy.capacity.is_extended_local()
                    || now < policy.monetary_admission_until()?),
            )
            && quota_condition(Reason::FundedAfterNow, until > now)
            && quota_condition(Reason::FundedHorizon, until <= policy.max_funded_until)
            && quota_condition(Reason::DrainHorizon, until - now >= policy.drain)
            && quota_condition(Reason::StageObjects, policy.stage_objects >= 8)
            && quota_condition(Reason::StageBytes, policy.stage_bytes >= 8 * 65536)
            && quota_condition(Reason::StageLifetime, policy.stage_lifetime >= 40)
            && quota_condition(Reason::CompletionRecords, policy.completion_records >= 64)
            && quota_condition(Reason::CompletionObjects, policy.completion_objects >= 8)
            && quota_condition(
                Reason::CompletionBytes,
                policy.completion_bytes >= 8 * 65536,
            )
            && quota_condition(
                Reason::PutScopeCount,
                puts.len() == if sender { 3 } else { 1 },
            ),
    )?;
    // Only the S26 recipient has a prospectively protected key. The sender
    // retains its complete key and final-output projection.
    quota(quota_condition(
        Reason::S26Mode,
        !s26 || (!sender && !retained),
    ))?;
    quota(quota_condition(
        Reason::LocalProfile,
        !current_local
            || (!retained
                && !s26
                && sealed_stream_limit
                    == if policy.capacity.is_extended_local() {
                        w::S28Local::SEALED_ARCHIVE_BYTES as u32
                    } else {
                        super::current_local::STREAM_LIMIT
                    }
                && (1..=if policy.capacity.is_extended_local() {
                    w::S28Local::MAX_PUBLICATIONS
                } else {
                    6
                })
                    .contains(&snapshots)),
    ))?;
    quota(quota_condition(
        Reason::RetainedProfile,
        if retained {
            sender && snapshots == 2 && sealed_stream_limit == 1_638_400
        } else {
            sealed_stream_limit != 1_638_400
        },
    ))?;
    let read = enrollment.read().grant();
    quota(quota_condition(
        Reason::ReadGrant,
        read.capacity == policy.capacity && read.right == 2,
    ))?;
    if completion {
        // A zero-new-object projection still authenticates the unchanged PUT
        // and sponsoring credentials whose already protected objects it reuses.
        for put in puts {
            let cap = at(Stage::ProjectionPut, || {
                p::Capability::parse_for_capacity(
                    put.bytes(),
                    enrollment.pin(),
                    metrics,
                    policy.capacity,
                )
            })?;
            quota(quota_condition(
                Reason::PutGrant,
                cap.grant().right == 1 && cap.grant().namespace == *enrollment.namespace(),
            ))?;
            at(Stage::ProjectionSponsor, || {
                a::Permission::verify(
                    sponsor(permissions, cap.grant(), enrollment)?.bytes(),
                    enrollment.pin(),
                    metrics,
                )
            })?;
        }
    }
    let mut used = vec![(0u64, 0u64); puts.len()];
    if retained || s26 || current_local {
        quota(quota_condition(
            Reason::PriorRenewal,
            prefix.renewal_count() == 0,
        ))?;
        for receipt in prefix.objects() {
            let fields = receipt.fields();
            let slot = puts
                .iter()
                .position(|put| put.grant().id == fields.put_grant)
                .ok_or_else(|| {
                    failure(
                        Stage::ProjectionPut,
                        Reason::PriorGrantAssociation,
                        Error::Busy,
                    )
                })?;
            used[slot].0 = add(used[slot].0, 1)?;
            used[slot].1 = add(used[slot].1, u64::from(fields.length))?;
        }
    }
    let base_used = used.clone();
    let mut plan = Vec::new();
    let mut serial = 0u64;
    let mut append = |slot: usize, lengths: Vec<u32>| -> Result<()> {
        let capability = puts
            .get(slot)
            .ok_or_else(|| failure(Stage::ProjectionPut, Reason::PutScopeCount, Error::Busy))?;
        // Reparse every loaded grant and permission against the original pin.
        let checked_put = at(Stage::ProjectionPut, || {
            p::Capability::parse_for_capacity(
                capability.bytes(),
                enrollment.pin(),
                metrics,
                policy.capacity,
            )
        })?;
        let grant = checked_put.grant();
        quota(quota_condition(
            Reason::PutGrant,
            grant.right == 1 && grant.namespace == *enrollment.namespace(),
        ))?;
        let funded = at(Stage::ProjectionSponsor, || {
            sponsor(permissions, grant, enrollment)
        })?;
        at(Stage::ProjectionSponsor, || {
            a::Permission::verify(funded.bytes(), enrollment.pin(), metrics)
        })?;
        let bytes = lengths
            .iter()
            .try_fold(0u64, |sum, length| add(sum, u64::from(*length)))?;
        let largest = lengths.iter().copied().max().ok_or(Error::Busy)?;
        let eligible = slot_eligibility(
            u64::from(largest),
            (lengths.len() as u64, bytes),
            used[slot],
            (0, 0),
            (
                u64::from(grant.max_object),
                u64::from(grant.max_objects),
                grant.max_bytes,
            ),
        );
        if !(eligible.0 && eligible.1 && eligible.2) {
            self::slot(
                slot,
                (lengths.len() as u64, bytes),
                used[slot],
                (0, 0),
                (
                    u64::from(grant.max_objects),
                    grant.max_bytes,
                    grant.max_object,
                ),
                eligible,
            );
        }
        quota(
            quota_condition(Reason::SlotObject, eligible.0)
                && quota_condition(Reason::SlotCount, eligible.1)
                && quota_condition(Reason::SlotBytes, eligible.2),
        )?;
        used[slot] = (
            add(used[slot].0, lengths.len() as u64)?,
            add(used[slot].1, bytes)?,
        );
        for chunk in lengths.chunks(8) {
            serial = add(serial, 1)?;
            let mut identity = b"PNDRS25-CAPACITY-PROJECTION\x01".to_vec();
            identity.extend(serial.to_be_bytes());
            identity.extend(funded.fields().grant);
            plan.push((
                funded.fields().grant,
                p::hash(&identity, metrics),
                chunk.to_vec(),
            ));
        }
        Ok(())
    };
    // The current final envelope is one object for each real output. Shared
    // recovery material is retained once per owner scope.
    if !retained && !completion {
        let mut lengths = vec![2048; note_count];
        if !(s26 || (current_local && !sender)) {
            lengths.insert(0, key_length);
        }
        if !lengths.is_empty() {
            append(0, lengths)?;
        }
    }
    if sender {
        let archive = at(Stage::ProjectionArchive, || {
            archive_lengths_for_capacity(sealed_stream_limit, policy.capacity)
        })?;
        let archive_objects = archive.len() as u64;
        // The current output collection occupies grant0; complete archives use the same
        // fixed next-fit preference as native_archive_slot, never split grants.
        let mut assigned = [0u64; 2];
        let archive_bytes = u64::from(sealed_stream_limit) + 5623;
        for _ in 0..snapshots {
            let mut selected = None;
            for slot in [1usize, 0] {
                let grant = puts[slot].grant();
                let ordinary_objects = if current_local {
                    add(
                        base_used[slot].0,
                        if slot == 0 && !completion {
                            1 + note_count as u64
                        } else {
                            0
                        },
                    )?
                } else if retained {
                    base_used[slot].0
                } else if slot == 0 {
                    1 + note_count as u64
                } else {
                    0
                };
                let ordinary_bytes = if current_local {
                    add(
                        base_used[slot].1,
                        if slot == 0 && !completion {
                            add(u64::from(key_length), 2048 * note_count as u64)?
                        } else {
                            0
                        },
                    )?
                } else if retained {
                    base_used[slot].1
                } else if slot == 0 {
                    add(u64::from(key_length), 2048 * note_count as u64)?
                } else {
                    0
                };
                let occupied_objects = assigned[slot]
                    .checked_mul(archive_objects)
                    .and_then(|n| n.checked_add(ordinary_objects))
                    .ok_or(Error::Busy)?;
                let occupied_bytes = assigned[slot]
                    .checked_mul(archive_bytes)
                    .and_then(|n| n.checked_add(ordinary_bytes))
                    .ok_or(Error::Busy)?;
                let eligible = slot_eligibility(
                    super::current_local::chunk_bytes(policy.capacity) as u64,
                    (archive_objects, archive_bytes),
                    (occupied_objects, occupied_bytes),
                    (0, 0),
                    (
                        u64::from(grant.max_object),
                        u64::from(grant.max_objects),
                        grant.max_bytes,
                    ),
                );
                if !(eligible.0 && eligible.1 && eligible.2) {
                    self::slot(
                        slot,
                        (archive_objects, archive_bytes),
                        (occupied_objects, occupied_bytes),
                        (0, 0),
                        (
                            u64::from(grant.max_objects),
                            grant.max_bytes,
                            grant.max_object,
                        ),
                        eligible,
                    );
                }
                if eligible.0 && eligible.1 && eligible.2 {
                    selected = Some(slot);
                    break;
                }
            }
            let slot = selected.ok_or_else(|| {
                failure(
                    Stage::SlotSelect,
                    Reason::NoEligibleWholeArchive,
                    Error::Busy,
                )
            })?;
            append(slot, archive.clone())?;
            assigned[slot] = add(assigned[slot], 1)?;
            append(2, vec![control_bytes(policy.capacity) as u32])?;
        }
        // One additional control set is retained as the finite completion tail.
        append(2, vec![control_bytes(policy.capacity) as u32])?;
    }
    let objects = used
        .iter()
        .try_fold(0u64, |sum, (objects, _)| add(sum, *objects))?;
    let bytes = used
        .iter()
        .try_fold(0u64, |sum, (_, bytes)| add(sum, *bytes))?;
    let new_objects = plan
        .iter()
        .try_fold(0u64, |sum, (_, _, lengths)| add(sum, lengths.len() as u64))?;
    let checked = at(Stage::SchedulePreflight, || {
        l::schedule_preflight_for_capacity(prefix, &plan, new_objects, policy.capacity)
    })?;
    let events = if retained || s26 || current_local {
        add(prefix.count(), add(new_objects, plan.len() as u64)?)?
    } else {
        add(objects, plan.len() as u64)?
    };
    quota(
        quota_condition(Reason::ProtectedSets, checked[0] <= policy.protected_sets)
            && quota_condition(
                Reason::ProtectedMembers,
                checked[1] <= policy.protected_members,
            )
            && quota_condition(Reason::ProtectedBytes, checked[2] <= policy.protected_bytes)
            && quota_condition(
                Reason::LifetimeReservations,
                checked[3] <= policy.lifetime_reservations,
            )
            && quota_condition(Reason::ReadObjects, objects <= u64::from(read.max_objects))
            && quota_condition(Reason::ReadBytes, bytes <= read.max_bytes)
            && quota_condition(
                Reason::CatalogEvents,
                add(events, policy.completion_records)? <= enrollment.max_events(),
            ),
    )?;
    let units = plan.iter().try_fold(0u64, |sum, (_, _, lengths)| {
        let kib = lengths.iter().try_fold(0u64, |sum, length| {
            add(sum, u64::from(*length).div_ceil(1024))
        })?;
        add(sum, add(add(1, lengths.len() as u64)?, kib)?)
    })?;
    // Cover protection at the maximum original funded horizon, every possible
    // publication transaction at full closure, and the retained32768 reserve.
    let existing_charge = if retained || s26 || current_local {
        prefix
            .retained_sets()
            .iter()
            .try_fold(0u64, |sum, set| add(sum, set.fields().charge))?
    } else {
        0
    };
    let protection_charge = add(
        existing_charge,
        if completion && units == 0 {
            0
        } else {
            at(Stage::ProjectionFunding, || {
                a::cost(units, now, policy.max_funded_until)
            })?
        },
    )?;
    let publication_units = add(
        add(
            1 + (policy.capacity.max_statement() as u64).div_ceil(1024),
            policy.protected_members,
        )?,
        policy.protected_bytes.div_ceil(1024) + policy.protected_members,
    )?;
    let publication_charge = if sender {
        publication_units
            .checked_mul(policy.capacity.max_transactions() as u64)
            .ok_or(Error::Busy)?
    } else {
        0
    };
    let charge = add(add(protection_charge, publication_charge)?, reserve)?;
    quota(quota_condition(
        Reason::ChargePrepaid,
        charge <= policy.prepaid,
    ))?;
    Ok([
        policy.prepaid,
        charge,
        objects,
        if completion {
            checked[0]
        } else {
            plan.len() as u64
        },
        bytes,
        policy.completion_records,
    ])
}

// This capability is available only after authenticated reconstruction of the
// exact four-publication prefix. It projects two remaining private snapshots
// against actual signed catalogs, per-grant lifetime usage and retained charges.
pub(super) fn s25_j6_completion(driver: &Driver) -> Result<()> {
    quota(
        driver.s25_j6_worker_selected()?
            && driver.publication_serial == 4
            && driver.sender.work == Path::new(l::PRIVATE_S25).join("p/send"),
    )?;
    let (members, sets, bytes) = mixed_j6_bounds()?;
    quota(
        members <= driver.sender.pair.capacity.max_members() as u64
            && sets <= driver.sender.pair.capacity.max_sets() as u64
            && bytes <= 10 * 1024 * 1024,
    )?;
    let now = driver.sender.now()?;
    for domain in 0..2 {
        let service = &driver.sender.services[domain];
        let prefix = driver.sender.catalog(domain)?;
        let root = driver
            .sender
            .work
            .parent()
            .ok_or(Error::Denied)?
            .join(if domain == 0 { "sa" } else { "sb" });
        let policy = l::original_funding_policy(&root, &service.catalog)?;
        project(
            &service.catalog,
            &service.puts,
            &service.funded,
            &prefix,
            &policy,
            now,
            policy.max_funded_until,
            32768,
            2,
            65536,
            true,
            1_638_400,
            true,
            &driver.sender.m,
        )?;
    }
    Ok(())
}
fn mixed_j6_bounds() -> Result<(u64, u64, u64)> {
    let mut members = 4u64;
    let mut sets = 2u64;
    let mut bytes = 3 * 65536u64 + 61129;
    for stream in [
        1_500_000, 1_500_000, 1_572_864, 1_572_864, 1_638_400, 1_638_400,
    ] {
        let archive = archive_lengths(stream)?;
        members = add(members, archive.len() as u64 + 1)?;
        sets = add(sets, archive.chunks(8).count() as u64 + 1)?;
        bytes = add(bytes, u64::from(stream) + 5623 + 61129)?;
    }
    Ok((members, sets, bytes))
}

// Complete fixed-size storage objects plus the exact final fragment. This is
// also the grouping used by actual native-publication preflight, before the
// separate encrypted control object/set is appended.
fn archive_lengths_for_capacity(limit: u32, capacity: w::Capacity) -> Result<Vec<u32>> {
    if !capacity.is_extended_local() {
        return archive_lengths(limit);
    }
    quota(u64::from(limit) == w::S28Local::SEALED_ARCHIVE_BYTES)?;
    let chunk = w::S28Local::ARCHIVE_CHUNK_BYTES as u32;
    let mut lengths = vec![5623];
    lengths.extend(std::iter::repeat_n(chunk, (limit / chunk) as usize));
    if limit % chunk != 0 {
        lengths.push(limit % chunk);
    }
    Ok(lengths)
}
fn archive_lengths(sealed_stream_limit: u32) -> Result<Vec<u32>> {
    quota(matches!(
        sealed_stream_limit,
        851_968 | 1_500_000 | 1_572_864 | 1_638_400
    ))?;
    let mut lengths = vec![5623];
    lengths.extend(std::iter::repeat_n(
        65536,
        (sealed_stream_limit / 65536) as usize,
    ));
    let tail = sealed_stream_limit % 65536;
    if tail != 0 {
        lengths.push(tail);
    }
    Ok(lengths)
}

#[cfg(test)]
mod codec_projection_tests {
    use super::*;
    #[test]
    fn s28_authenticated_preflight_refusals_preserve_protected_state() -> Result<()> {
        use pndr_mailbox::{metric, store::Limits};
        use std::os::unix::fs::DirBuilderExt;
        // Closed component stage labels only; never emit paths, credentials,
        // signed records or arbitrary parser input when this fixture fails.
        let stage = std::cell::Cell::new("PREPARE");
        struct FailureStage<'a>(&'a std::cell::Cell<&'static str>);
        impl Drop for FailureStage<'_> {
            fn drop(&mut self) {
                if self.0.get() != "COMPLETE" {
                    eprintln!("S28_PREFLIGHT_CONTROL_FAILED stage={}", self.0.get());
                }
            }
        }
        let _failure_stage = FailureStage(&stage);
        struct Clock;
        impl a::Clock for Clock {
            fn seconds(&self) -> Result<u64> {
                Ok(100)
            }
        }
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let parent = std::env::temp_dir().join(format!(
            "cec-s28-preflight-{}-{}",
            std::process::id(),
            hex_id(&l::random()?)
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .map_err(|_| Error::StorageUnavailable)?;
        let _cleanup = Cleanup(parent.clone());
        let metrics = Arc::new(Metrics::default());
        let cap = w::Capacity::S28LocalV1;
        let namespace = [2; 32];
        let policy = a::Policy::s28_local([3; 32], [4; 32], 100)?;
        let stages = [[5; 32], [6; 32], [7; 32]];
        let grants = stages
            .into_iter()
            .chain([[8; 32]])
            .enumerate()
            .map(|(i, id)| p::Grant {
                capacity: cap,
                namespace,
                id,
                right: if i < 3 { 1 } else { 2 },
                max_object: cap.max_object() as u32,
                max_bytes: w::S28Local::NAMESPACE_BYTES,
                max_objects: w::S28Local::NAMESPACE_OBJECTS,
                generation: 1,
            })
            .collect::<Vec<_>>();
        let mut permissions = [1, 2]
            .into_iter()
            .flat_map(|right| {
                stages
                    .into_iter()
                    .enumerate()
                    .map(move |(i, stage)| a::PermissionFields {
                        namespace,
                        grant: if right == 1 {
                            stage
                        } else {
                            [26 + i as u8; 32]
                        },
                        account: [3; 32],
                        policy: [4; 32],
                        stage,
                        set_request: [0; 32],
                        generation: 1,
                        right,
                    })
            })
            .collect::<Vec<_>>();
        permissions.push(a::PermissionFields {
            namespace,
            grant: [30; 32],
            account: policy.account,
            policy: policy.id,
            stage: stages[2],
            set_request: [31; 32],
            generation: 1,
            right: 3,
        });
        let discover = c::DiscoverFields::new(namespace, [9; 32], [10; 32], 1, 8)?;
        let lane = j::LaneFields {
            lane: [11; 32],
            config: cap.config_binding(namespace, policy.account, policy.id, [11; 32]),
            writer_generation: 1,
            writer_session: [12; 32],
            writer_grant: [13; 32],
            read_grant: [14; 32],
            recovery_grant: [15; 32],
        };
        let provision = |leaf: &str, limits| {
            Store::provision_journal_service(
                &parent.join(leaf),
                [1; 32],
                namespace,
                limits,
                grants.clone(),
                policy.clone(),
                permissions.clone(),
                discover.clone(),
                c::reserved_metadata(&policy)?,
                lane.clone(),
                None,
                metrics.clone(),
            )
        };
        stage.set("PROVISION_VALID");
        let (funded, _, _) = provision(
            "valid",
            Limits {
                objects: w::S28Local::NAMESPACE_OBJECTS,
                bytes: w::S28Local::NAMESPACE_BYTES,
            },
        )?;
        let root = parent.join("valid");
        // Read only the configuration produced immediately above. Parse the
        // maintained framing and authenticate its actual signed capabilities.
        stage.set("READ_CONFIG");
        let config = std::fs::read(root.join("config")).map_err(|_| Error::StorageUnavailable)?;
        stage.set("PARSE_CONFIG");
        let mut outer = l::Cursor::new(&config);
        outer.tag(b"PNDRJ12F\x01")?;
        let mut base = l::Cursor::new(outer.blob(j::MAX_CONFIG12)?);
        base.tag(b"PNDRS11N\x01")?;
        base.blob(j::MAX_CONFIG12)?;
        base.blob(j::MAX_CONFIG12)?;
        let mut cat = l::Cursor::new(base.blob(j::MAX_CONFIG12)?);
        cat.tag(b"PNDRS11F\x01")?;
        let catalog = cat.array()?;
        let max_events = u64::from_be_bytes(cat.array()?);
        cat.array::<8>()?;
        stage.set("VERIFY_DISCOVER_CAPABILITY");
        let discover = c::Discover::parse(cat.take(243)?, &funded.legacy.pin, &metrics)?;
        cat.end()?;
        let read = funded
            .legacy
            .capabilities
            .iter()
            .find(|x| x.grant().right == 2)
            .ok_or(Error::Invalid)?
            .clone();
        stage.set("VERIFY_CATALOG_ENROLLMENT");
        let enrollment = c::Enrollment::new(
            funded.legacy.pin.clone(),
            namespace,
            catalog,
            p::hash(&config, &metrics),
            max_events,
            policy.account,
            policy.id,
            1,
            discover,
            read.clone(),
            &metrics,
        )?;
        stage.set("OPEN_DISPOSABLE_PROVIDER");
        let store = Store::open_with_clock(&root, metrics.clone(), Arc::new(Clock))?;
        let call = |op, permission: &a::Permission, query, body: &[u8]| {
            let raw = a::request(op, permission, query, body)?;
            let header = a::Header10::parse(
                raw.len() - 4,
                &raw[4..4 + a::HEADER],
                &store.pin(),
                &metrics,
            )?;
            store.handle10(&header, &raw[4 + a::HEADER..])
        };
        stage.set("SELECT_ORIGINAL_PERMISSIONS");
        let stage_permission = funded
            .permissions
            .iter()
            .find(|x| x.fields().right == 1 && x.fields().stage == stages[0])
            .ok_or(Error::Invalid)?;
        let protect = funded
            .permissions
            .iter()
            .find(|x| x.fields().right == 2 && x.fields().stage == stages[0])
            .ok_or(Error::Invalid)?;
        let object = [40; 32];
        let bytes = b"S28 disposable protected refusal control";
        stage.set("RESERVE_PROTECTED_OBJECT");
        let ticket = call(
            1,
            stage_permission,
            object,
            &a::reserve_body(object, bytes.len() as u32, p::hash(bytes, &metrics), 140),
        )?;
        let mut body = ticket;
        body.extend(bytes);
        stage.set("MATERIALIZE_AND_VERIFY_RECEIPT");
        let receipt = p::Receipt::verify(
            &call(2, stage_permission, object, &body)?,
            &store.pin(),
            &namespace,
            &object,
            &metrics,
        )?;
        stage.set("VERIFY_MATERIALIZED_BYTES");
        receipt.verify_bytes(bytes, &metrics)?;
        stage.set("PROTECT_EXISTING_OBJECT");
        let protected = call(
            3,
            protect,
            [41; 32],
            &a::protect_body(7300, &[a::Association::from_receipt(&receipt)])?,
        )?;
        let prefix = || -> Result<c::VerifiedCatalogPrefix> {
            let challenge = l::random()?;
            let catalog_call = |op, query, body: &[u8]| {
                let raw = c::request(op, enrollment.discover(), query, body)?;
                let header = c::Header11::parse(
                    raw.len() - 4,
                    &raw[4..4 + c::HEADER],
                    &store.pin(),
                    &metrics,
                )?;
                store.handle11(&header, &raw[4 + c::HEADER..])
            };
            stage.set("READ_CATALOG_HEAD");
            let raw = catalog_call(1, challenge, &[])?;
            stage.set("VERIFY_CATALOG_HEAD");
            let head = c::Head::verify(&raw, &enrollment, &challenge, &metrics)?;
            stage.set("BEGIN_CATALOG_VERIFIER");
            let mut verifier =
                c::Verifier::begin(enrollment.clone(), &raw, challenge, None, &metrics)
                    .map_err(|_| Error::Invalid)?;
            let mut offset = 0;
            while offset < head.count() {
                let query = l::random()?;
                let limit = enrollment.discover().max_page();
                stage.set("VERIFY_CATALOG_PAGE");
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
            stage.set("FINISH_CATALOG_VERIFIER");
            verifier.finish().map_err(|_| Error::Invalid)
        };
        let before = prefix()?;
        stage.set("CHECK_PROTECTED_PREFIX");
        l::need(
            before.objects().len() == 1
                && before.retained_sets().len() == 1
                && before.retained_sets()[0].bytes() == protected,
        )?;
        let puts = funded
            .legacy
            .capabilities
            .iter()
            .filter(|x| x.grant().right == 1)
            .cloned()
            .collect::<Vec<_>>();
        let project = |now, until, reserve| {
            project_mode(
                &enrollment,
                &puts,
                &funded.permissions,
                &before,
                &policy,
                now,
                until,
                reserve,
                1,
                1216,
                true,
                w::S28Local::SEALED_ARCHIVE_BYTES as u32,
                false,
                false,
                true,
                &metrics,
            )
        };
        stage.set("POSITIVE_PREFLIGHT");
        let positive = project(100, 7300, 32768)?;
        l::need(positive[1] <= positive[0])?;
        let mark = || {
            let m = metrics.snapshot_s12();
            [
                m[metric::SYNC_BATCH],
                m[metric::RESERVATION],
                m[metric::PROTECTED_SET],
                m[metric::PROTECTED_MEMBER],
            ]
        };
        let mutations = mark();
        stage.set("INSUFFICIENT_FUNDING_REFUSAL");
        let insufficient = add(32768, add(positive[0] - positive[1], 1)?)?;
        assert!(matches!(project(100, 7300, insufficient), Err(Error::Busy)));
        stage.set("EXPIRED_ADMISSION_REFUSAL");
        let cutoff = policy.monetary_admission_until()?;
        assert!(matches!(
            project(cutoff, cutoff + policy.drain, 32768),
            Err(Error::Busy)
        ));
        assert!(matches!(
            project(
                policy.max_funded_until,
                policy.max_funded_until + policy.drain,
                32768
            ),
            Err(Error::Busy)
        ));
        // Keep the valid policy unchanged; only backing completion resources
        // are one unit short. Rejection must precede durable provider state.
        stage.set("INSUFFICIENT_COMPLETION_BACKING_REFUSAL");
        for (leaf, limits) in [
            (
                "short-objects",
                Limits {
                    objects: (policy.stage_objects
                        + policy.protected_members
                        + policy.completion_objects
                        - 1) as u32,
                    bytes: w::S28Local::NAMESPACE_BYTES,
                },
            ),
            (
                "short-bytes",
                Limits {
                    objects: w::S28Local::NAMESPACE_OBJECTS,
                    bytes: policy.stage_bytes + policy.protected_bytes + policy.completion_bytes
                        - 1,
                },
            ),
        ] {
            assert!(matches!(provision(leaf, limits), Err(Error::Invalid)));
            for name in ["seed", "config", "db"] {
                assert!(!parent.join(leaf).join(name).exists());
            }
        }
        stage.set("CHECK_PROTECTED_MUTATION_COUNTERS");
        l::need(mark() == mutations)?;
        let after = prefix()?;
        stage.set("CHECK_PROTECTED_PREFIX_UNCHANGED");
        l::need(
            (after.count(), after.tail()) == (before.count(), before.tail())
                && after.retained_sets()[0].bytes() == protected,
        )?;
        stage.set("READ_BACK_PROTECTED_OBJECT");
        let (actual_receipt, actual) = store.get(&read, object)?;
        stage.set("VERIFY_PROTECTED_READBACK");
        actual_receipt.verify_bytes(bytes, &metrics)?;
        stage.set("CHECK_PROTECTED_CONFIG_AND_BYTES_UNCHANGED");
        l::need(
            actual.as_slice() == bytes
                && std::fs::read(root.join("config")).map_err(|_| Error::StorageUnavailable)?
                    == config,
        )?;
        stage.set("CREATE_COMPLETED_DELIVERY_TRIPLET");
        let frame_bytes = [vec![0xa7; 2048], vec![0xb8; 2048]];
        let digests = [
            p::hash(bytes, &metrics),
            p::hash(&frame_bytes[0], &metrics),
            p::hash(&frame_bytes[1], &metrics),
        ];
        fresh_current_recipient(&before, digests[0], bytes.len() as u32)?;
        for (index, payload) in frame_bytes.iter().enumerate() {
            let object = [42 + index as u8; 32];
            let ticket = call(
                1,
                stage_permission,
                object,
                &a::reserve_body(object, 2048, p::hash(payload, &metrics), 140),
            )?;
            let mut materialize = ticket;
            materialize.extend(payload);
            let receipt = p::Receipt::verify(
                &call(2, stage_permission, object, &materialize)?,
                &store.pin(),
                &namespace,
                &object,
                &metrics,
            )?;
            receipt.verify_bytes(payload, &metrics)?;
            if index == 1 {
                stage.set("UNPROTECTED_COMPLETED_FRAME_REFUSAL");
                let incomplete = prefix()?;
                assert!(matches!(
                    completed_outputs(
                        &incomplete,
                        &puts[0],
                        &digests,
                        bytes.len() as u32,
                        100,
                        7300,
                        true
                    ),
                    Err(Error::Busy)
                ));
            }
            call(
                3,
                protect,
                [44 + index as u8; 32],
                &a::protect_body(7300, &[a::Association::from_receipt(&receipt)])?,
            )?;
        }
        let complete = prefix()?;
        let completion_mutations = mark();
        stage.set("AUTHENTICATED_COMPLETED_TRIPLET_POSITIVE");
        completed_outputs(
            &complete,
            &puts[0],
            &digests,
            bytes.len() as u32,
            100,
            7300,
            true,
        )?;
        completed_outputs(
            &complete,
            &puts[0],
            &digests,
            bytes.len() as u32,
            100,
            7300,
            false,
        )?;
        let complete_project = |sender, until, reserve| {
            project_completion(
                &enrollment,
                if sender {
                    puts.as_slice()
                } else {
                    std::slice::from_ref(&puts[0])
                },
                &funded.permissions,
                &complete,
                &policy,
                100,
                until,
                reserve,
                1,
                bytes.len() as u32,
                sender,
                w::S28Local::SEALED_ARCHIVE_BYTES as u32,
                &metrics,
            )
        };
        let recipient_report = complete_project(false, 7300, 32768)?;
        let sender_report = complete_project(true, 7300, 32768)?;
        l::need(
            recipient_report[2] == 3
                && recipient_report[3] == 3
                && recipient_report[4] == bytes.len() as u64 + 4096
                && sender_report[2] > 3
                && sender_report[1] <= sender_report[0],
        )?;
        stage.set("FRESH_MODE_REJECTS_COMPLETED_RECIPIENT");
        assert!(fresh_current_recipient(&complete, digests[0], bytes.len() as u32).is_err());
        // A separately approved current operation may target this same funded
        // receiving namespace. Existing notes neither replace its selected key
        // nor require a new namespace or overwrite their earlier receipts.
        stage.set("CURRENT_RECIPIENT_REUSES_AUTHENTICATED_HISTORY");
        fresh_recipient_with_history(&complete, digests[0], bytes.len() as u32)?;
        assert!(fresh_recipient_with_history(&complete, [99; 32], bytes.len() as u32).is_err());
        assert!(
            fresh_recipient_with_history(&complete, digests[0], bytes.len() as u32 + 1).is_err()
        );
        completed_outputs(
            &complete,
            &puts[0],
            &digests[..2],
            bytes.len() as u32,
            100,
            7300,
            false,
        )?;
        assert!(
            completed_outputs(
                &complete,
                &puts[0],
                &digests[..2],
                bytes.len() as u32,
                100,
                7300,
                true
            )
            .is_err()
        );
        stage.set("COMPLETED_TRIPLET_BINDING_AND_TERM_REFUSALS");
        let mut wrong = digests;
        wrong[1] = [99; 32];
        assert!(
            completed_outputs(
                &complete,
                &puts[0],
                &wrong,
                bytes.len() as u32,
                100,
                7300,
                true
            )
            .is_err()
        );
        assert!(
            completed_outputs(
                &complete,
                &puts[0],
                &digests,
                bytes.len() as u32 + 1,
                100,
                7300,
                true
            )
            .is_err()
        );
        assert!(
            completed_outputs(
                &complete,
                &puts[1],
                &digests,
                bytes.len() as u32,
                100,
                7300,
                true
            )
            .is_err()
        );
        assert!(
            completed_outputs(
                &complete,
                &puts[0],
                &digests,
                bytes.len() as u32,
                100,
                7301,
                true
            )
            .is_err()
        );
        assert!(
            completed_outputs(
                &complete,
                &puts[0],
                &digests,
                bytes.len() as u32,
                7300,
                7400,
                true
            )
            .is_err()
        );
        stage.set("COMPLETION_FUNDING_REFUSAL");
        let insufficient = add(32768, add(sender_report[0] - sender_report[1], 1)?)?;
        assert!(matches!(
            complete_project(true, 7300, insufficient),
            Err(Error::Busy)
        ));
        l::need(mark() == completion_mutations)?;
        let unchanged = prefix()?;
        l::need((unchanged.count(), unchanged.tail()) == (complete.count(), complete.tail()))?;
        stage.set("COMPLETE");
        Ok(())
    }

    #[test]
    fn s28_local_complete_current_publication_envelope() -> Result<()> {
        let cap = w::Capacity::S28LocalV1;
        let archive = archive_lengths_for_capacity(w::S28Local::SEALED_ARCHIVE_BYTES as u32, cap)?;
        assert_eq!(archive.len(), 15);
        assert_eq!(archive.chunks(8).count(), 2);
        let publications = w::S28Local::MAX_PUBLICATIONS;
        let members = publications * (archive.len() + 1) + 4;
        let sets = publications * (archive.chunks(8).count() + 1) + 2;
        assert_eq!((members, sets), (5636, 1058));
        assert!(members <= cap.max_members() && sets <= cap.max_sets());
        let bytes = publications as u64
            * (w::S28Local::SEALED_ARCHIVE_BYTES + 5623 + control_bytes(cap))
            + control_bytes(cap)
            + 3 * 65536;
        assert!(bytes <= w::S28Local::PROTECTED_BYTES);
        assert!(
            archive_lengths_for_capacity(
                w::S28Local::SEALED_ARCHIVE_BYTES as u32,
                w::Capacity::S18LabV1
            )
            .is_err()
        );
        Ok(())
    }
    #[test]
    fn current_local_ten_full_snapshots_keep_unchanged_authenticated_caps() -> Result<()> {
        let archive = archive_lengths(super::super::current_local::STREAM_LIMIT)?;
        let count = super::super::current_local::PUBLICATION_LIMIT as usize;
        assert_eq!((archive.len(), archive.chunks(8).count()), (14, 2));
        assert_eq!(count * (archive.len() + 1) + 4, 154);
        assert_eq!(count * (archive.chunks(8).count() + 1) + 2, 32);
        assert!(count * (851968 + 5623 + 61129) + 3 * 65536 + 61129 <= 10 * 1024 * 1024);
        assert!(archive_lengths(851969).is_err());
        Ok(())
    }
    #[test]
    fn retained_j6_mixed_prefix_fits_but_fresh_six_j6_does_not() -> Result<()> {
        assert_eq!(mixed_j6_bounds()?, (160, 30, 10_080_777));
        let j6 = archive_lengths(1_638_400)?;
        assert_eq!((j6.len(), j6.chunks(8).count()), (26, 4));
        assert!(6 * (j6.len() + 1) + 4 > 160);
        assert!(6 * (1_638_400u64 + 5623 + 61129) + 3 * 65536 + 61129 > 10 * 1024 * 1024);
        Ok(())
    }
    #[test]
    fn exact_j5_storage_grouping_stays_inside_original_finite_capacity() -> Result<()> {
        let old = archive_lengths(1_500_000)?;
        assert_eq!((old.len(), old.chunks(8).count()), (24, 3));
        let j5 = archive_lengths(1_572_864)?;
        assert_eq!((j5.len(), j5.chunks(8).count()), (25, 4));
        assert_eq!(
            j5.iter().map(|n| u64::from(*n)).sum::<u64>(),
            1_572_864 + 5623
        );
        let members = 6 * (j5.len() + 1) + 4;
        let sets = 6 * (j5.chunks(8).count() + 1) + 2;
        let bytes = 6 * (1_572_864u64 + 5623 + 61129) + 3 * 65536 + 61129;
        assert_eq!((members, sets, bytes), (160, 32, 10_095_433));
        assert!(bytes <= 10 * 1024 * 1024);
        assert!(archive_lengths(1_572_865).is_err());
        Ok(())
    }
}
