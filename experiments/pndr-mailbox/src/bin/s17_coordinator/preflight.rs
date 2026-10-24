//! Closed, non-authorizing diagnostics. No request, grant, object or path data.
use super::*;
#[derive(Clone, Copy, Debug)]
pub(in super::super) enum Stage {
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
    quota(
        policy.capacity == w::Capacity::S18LabV1
            && policy.account == *enrollment.account()
            && policy.id == *enrollment.policy()
            && now > 0
            && now < policy.new_admission_until
            && until > now
            && until <= policy.max_funded_until
            && until - now >= policy.drain
            && policy.stage_objects >= 8
            && policy.stage_bytes >= 8 * 65536
            && policy.stage_lifetime >= 40
            && policy.completion_records >= 64
            && policy.completion_objects >= 8
            && policy.completion_bytes >= 8 * 65536
            && puts.len() == if sender { 3 } else { 1 },
    )?;
    // Only the S26 recipient has a prospectively protected key. The sender
    // retains its unchanged complete key/note/reference triplet projection.
    quota(!s26 || (!sender && !retained))?;
    quota(
        !current_local
            || (!retained
                && !s26
                && sealed_stream_limit == super::current_local::STREAM_LIMIT
                && (1..=6).contains(&snapshots)),
    )?;
    quota(if retained {
        sender && snapshots == 2 && sealed_stream_limit == 1_638_400
    } else {
        sealed_stream_limit != 1_638_400
    })?;
    let read = enrollment.read().grant();
    quota(read.capacity == policy.capacity && read.right == 2)?;
    let mut used = vec![(0u64, 0u64); puts.len()];
    if retained || s26 || current_local {
        quota(prefix.renewal_count() == 0)?;
        for receipt in prefix.objects() {
            let fields = receipt.fields();
            let slot = puts
                .iter()
                .position(|put| put.grant().id == fields.put_grant)
                .ok_or(Error::Busy)?;
            used[slot].0 = add(used[slot].0, 1)?;
            used[slot].1 = add(used[slot].1, u64::from(fields.length))?;
        }
    }
    let base_used = used.clone();
    let mut plan = Vec::new();
    let mut serial = 0u64;
    let mut append = |slot: usize, lengths: Vec<u32>| -> Result<()> {
        let capability = puts.get(slot).ok_or(Error::Busy)?;
        // Reparse every loaded grant and permission against the original pin.
        let checked_put = p::Capability::parse_for_capacity(
            capability.bytes(),
            enrollment.pin(),
            metrics,
            policy.capacity,
        )?;
        let grant = checked_put.grant();
        quota(grant.right == 1 && grant.namespace == *enrollment.namespace())?;
        let funded = sponsor(permissions, grant, enrollment)?;
        a::Permission::verify(funded.bytes(), enrollment.pin(), metrics)?;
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
        quota(eligible.0 && eligible.1 && eligible.2)?;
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
    // New S25 note and reference are exactly the opted-in padded2048 bytes.
    if !retained {
        append(
            0,
            if s26 || (current_local && !sender) {
                vec![2048, 2048]
            } else {
                vec![key_length, 2048, 2048]
            },
        )?;
    }
    if sender {
        let archive = archive_lengths(sealed_stream_limit)?;
        let archive_objects = archive.len() as u64;
        // The ordinary triplet occupies grant0; complete archives use the same
        // fixed next-fit preference as native_archive_slot, never split grants.
        let mut assigned = [0u64; 2];
        let archive_bytes = u64::from(sealed_stream_limit) + 5623;
        for _ in 0..snapshots {
            let mut selected = None;
            for slot in [1usize, 0] {
                let grant = puts[slot].grant();
                let ordinary_objects = if current_local {
                    add(base_used[slot].0, if slot == 0 { 3 } else { 0 })?
                } else if retained {
                    base_used[slot].0
                } else if slot == 0 {
                    3
                } else {
                    0
                };
                let ordinary_bytes = if current_local {
                    add(
                        base_used[slot].1,
                        if slot == 0 {
                            add(u64::from(key_length), 4096)?
                        } else {
                            0
                        },
                    )?
                } else if retained {
                    base_used[slot].1
                } else if slot == 0 {
                    add(u64::from(key_length), 4096)?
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
                    65536,
                    (archive_objects, archive_bytes),
                    (occupied_objects, occupied_bytes),
                    (0, 0),
                    (
                        u64::from(grant.max_object),
                        u64::from(grant.max_objects),
                        grant.max_bytes,
                    ),
                );
                if eligible.0 && eligible.1 && eligible.2 {
                    selected = Some(slot);
                    break;
                }
            }
            let slot = selected.ok_or(Error::Busy)?;
            append(slot, archive.clone())?;
            assigned[slot] = add(assigned[slot], 1)?;
            append(2, vec![61129])?;
        }
        // One additional control set is retained as the finite completion tail.
        append(2, vec![61129])?;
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
    let checked = l::schedule_preflight_for_capacity(prefix, &plan, new_objects, policy.capacity)?;
    let events = if retained || s26 || current_local {
        add(prefix.count(), add(new_objects, plan.len() as u64)?)?
    } else {
        add(objects, plan.len() as u64)?
    };
    quota(
        checked[0] <= policy.protected_sets
            && checked[1] <= policy.protected_members
            && checked[2] <= policy.protected_bytes
            && checked[3] <= policy.lifetime_reservations
            && objects <= u64::from(read.max_objects)
            && bytes <= read.max_bytes
            && add(events, policy.completion_records)? <= enrollment.max_events(),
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
        a::cost(units, now, policy.max_funded_until)?,
    )?;
    let publication_units = add(
        add(1 + 50, policy.protected_members)?,
        policy.protected_bytes.div_ceil(1024) + policy.protected_members,
    )?;
    let publication_charge = if sender {
        publication_units
            .checked_mul(w::MAX_TRANSACTIONS as u64)
            .ok_or(Error::Busy)?
    } else {
        0
    };
    let charge = add(add(protection_charge, publication_charge)?, reserve)?;
    quota(charge <= policy.prepaid)?;
    Ok([
        policy.prepaid,
        charge,
        objects,
        plan.len() as u64,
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
