//! Fresh genuine funded stores; no retained S30 state or service processes.
use super::*;
use std::{os::unix::fs::DirBuilderExt, path::PathBuf, sync::atomic::AtomicU64};

struct TestClock(AtomicU64);
impl Clock for TestClock {
    fn seconds(&self) -> Result<u64> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn fixture(policy: Policy) -> Result<(Temp, Store, Arc<TestClock>, FundedProvisioned)> {
    let mut random = [0; 8];
    getrandom::fill(&mut random).map_err(|_| Error::StorageUnavailable)?;
    let temp = Temp(std::env::temp_dir().join(format!(
        "pndr-timely-completion-{}-{}",
        std::process::id(),
        u64::from_be_bytes(random)
    )));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&temp.0)
        .map_err(|_| Error::StorageUnavailable)?;
    let namespace = [2; 32];
    let stage = [5; 32];
    let current = policy.capacity == Capacity::S28LocalV1;
    let grants = [(1, stage), (2, [7; 32])]
        .into_iter()
        .map(|(right, id)| Grant {
            capacity: policy.capacity,
            namespace,
            id,
            right,
            max_object: policy.capacity.max_object() as u32,
            max_objects: 16,
            max_bytes: if current { 64 * 1024 * 1024 } else { 1048576 },
            generation: 1,
        })
        .collect();
    let permissions = [
        (1, stage, [0; 32]),
        (2, [6; 32], [0; 32]),
        (3, [8; 32], [9; 32]),
    ]
    .into_iter()
    .map(|(right, grant, set_request)| PermissionFields {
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
    let metrics = Arc::new(Metrics::default());
    let limits = Limits {
        objects: if current {
            crate::publication::wire::S28Local::NAMESPACE_OBJECTS
        } else {
            64
        },
        bytes: if current {
            crate::publication::wire::S28Local::NAMESPACE_BYTES
        } else {
            1048576
        },
    };
    let provisioned = if current {
        // Current S28 enrollment requires its signed discovery and journal
        // bindings; the bare legacy funded constructor intentionally refuses it.
        let lane = [10; 32];
        let journal = super::super::journal::LaneFields {
            lane,
            config: policy
                .capacity
                .config_binding(namespace, policy.account, policy.id, lane),
            writer_generation: 1,
            writer_session: [11; 32],
            writer_grant: [12; 32],
            read_grant: [13; 32],
            recovery_grant: [14; 32],
        };
        let reserved = super::super::catalog::reserved_metadata(&policy)?;
        Store::provision_journal_service(
            &temp.0.join("namespace"),
            [1; 32],
            namespace,
            limits,
            grants,
            policy,
            permissions,
            super::super::catalog::DiscoverFields::new(namespace, [15; 32], [16; 32], 1, 2)?,
            reserved,
            journal,
            None,
            metrics.clone(),
        )?
        .0
    } else {
        Store::provision_funded(
            &temp.0.join("namespace"),
            [1; 32],
            namespace,
            limits,
            grants,
            policy,
            permissions,
            metrics.clone(),
        )?
    };
    let clock = Arc::new(TestClock(AtomicU64::new(100)));
    let store = Store::open_with_clock(&temp.0.join("namespace"), metrics, clock.clone())?;
    Ok((temp, store, clock, provisioned))
}
fn permission(provisioned: &FundedProvisioned, right: u8) -> Result<Permission> {
    provisioned
        .permissions
        .iter()
        .find(|p| p.fields().right == right)
        .cloned()
        .ok_or(Error::Invalid)
}
fn call(
    store: &Store,
    permission: &Permission,
    op: u8,
    request: u8,
    body: &[u8],
) -> Result<Vec<u8>> {
    store.handle10(
        &Header10 {
            op,
            permission: permission.clone(),
            request: [request; 32],
            length: body.len(),
        },
        body,
    )
}
fn accounting(store: &Store) -> Result<[u64; 16]> {
    let raw = store.required(ACCOUNTING, 128)?;
    let mut counts = [0; 16];
    for (i, n) in raw.chunks_exact(8).enumerate() {
        counts[i] = u64::from_be_bytes(n.try_into().map_err(|_| Error::Invalid)?);
    }
    Ok(counts)
}
fn reserve(store: &Store, permission: &Permission, request: u8, payload: &[u8]) -> Result<Vec<u8>> {
    call(
        store,
        permission,
        1,
        request,
        &reserve_body(
            [request + 10; 32],
            payload.len() as u32,
            hash(payload, &store.metrics),
            140,
        ),
    )
}
fn materialize(
    store: &Store,
    permission: &Permission,
    request: u8,
    ticket: &[u8],
    payload: &[u8],
) -> Result<Vec<u8>> {
    let mut body = ticket.to_vec();
    body.extend(payload);
    call(store, permission, 2, request, &body)
}

#[test]
fn exact_reserve_reuses_one_fresh_audit_and_later_physical_corruption_refuses() -> Result<()> {
    let (_temp, store, clock, provisioned) = fixture(Policy::s28_local([3; 32], [4; 32], 100)?)?;
    let stage = permission(&provisioned, 1)?;
    let sponsor = permission(&provisioned, 2)?;
    let payload = vec![21; 64];
    let mut tickets = Vec::new();
    let mut members = Vec::new();
    for request in 31..34 {
        let ticket = reserve(&store, &stage, request, &payload)?;
        let raw = materialize(&store, &stage, request, &ticket, &payload)?;
        let receipt = Receipt::verify(
            &raw,
            &store.pin(),
            &store.config.namespace,
            &[request + 10; 32],
            &store.metrics,
        )?;
        members.push(Association::from_receipt(&receipt));
        tickets.push(ticket);
    }
    clock.0.store(101, Ordering::SeqCst);
    call(&store, &sponsor, 3, 50, &protect_body(10000, &members)?)?;
    let body = reserve_body([41; 32], payload.len() as u32, members[0].digest, 140);
    let counts = accounting(&store)?;
    let oracle = store.test_oracle()?;
    assert_eq!(oracle, [3, 3, 3, 3, 3, 192]);

    // Measure one complete current audit with the same independent permission
    // check as handle10. Replay adds only its saved-ticket lookup/WAL barrier;
    // rebuilding historical reservations/protections would repeat crypto and
    // physical reads even though the write lock has never been released.
    let before = store.metrics.snapshot();
    store.authorize10(&stage)?;
    store.audit()?;
    let after = store.metrics.snapshot();
    let audit: [u64; metric::COUNT] = std::array::from_fn(|i| after[i] - before[i]);
    assert!(audit[metric::HASH] >= members.len() as u64);
    assert!(audit[metric::VERIFY] > 0);
    for _ in 0..2 {
        let before = store.metrics.snapshot();
        assert_eq!(call(&store, &stage, 1, 31, &body)?, tickets[0]);
        let after = store.metrics.snapshot();
        for counter in [metric::HASH, metric::VERIFY] {
            assert_eq!(after[counter] - before[counter], audit[counter]);
        }
        for counter in [metric::LOOKUP, metric::READBACK, metric::WAL_BARRIER] {
            assert_eq!(after[counter] - before[counter], audit[counter] + 1);
        }
        assert_eq!(after[metric::EXACT_RETRY] - before[metric::EXACT_RETRY], 1);
        assert_eq!(after[metric::SYNC_BATCH], before[metric::SYNC_BATCH]);
        assert_eq!(accounting(&store)?, counts);
        assert_eq!(store.test_oracle()?, oracle);
    }

    // A later request must authenticate current bytes rather than retain a
    // successful request's ledger. Keep signed receipts and accounting intact
    // while corrupting one protected physical object in this disposable store.
    let mut corrupted = payload;
    corrupted[0] ^= 1;
    let mut batch = WriteBatch::default();
    batch.put(key(b'O', &[&store.config.namespace, &[41; 32]]), corrupted);
    store
        .db
        .write_opt(batch, &durability())
        .map_err(|_| Error::StorageUnavailable)?;
    assert!(matches!(
        call(&store, &stage, 1, 31, &body),
        Err(Error::IntegrityFailure)
    ));
    assert_eq!(accounting(&store)?, counts);
    assert!(matches!(
        call(&store, &stage, 1, 31, &body),
        Err(Error::StorageUnavailable)
    ));
    Ok(())
}

#[test]
fn s30_timely_materialized_bytes_get_fresh_protection_after_stage_expiry() -> Result<()> {
    let (temp, store, clock, provisioned) = fixture(Policy::s28_local([3; 32], [4; 32], 100)?)?;
    let stage = permission(&provisioned, 1)?;
    let sponsor = permission(&provisioned, 2)?;
    let payload = vec![21; 64];
    let ticket = reserve(&store, &stage, 31, &payload)?;
    let unmaterialized = reserve(&store, &stage, 32, &payload)?;
    clock.0.store(101, Ordering::SeqCst);
    let raw = materialize(&store, &stage, 31, &ticket, &payload)?;
    let receipt = Receipt::verify(
        &raw,
        &store.pin(),
        &store.config.namespace,
        &[41; 32],
        &store.metrics,
    )?;
    let association = Association::from_receipt(&receipt);
    let before = accounting(&store)?;
    assert_eq!(
        (before[3], before[4], before[8], before[10], before[11]),
        (1, 64, 0, 1, 64)
    );
    clock.0.store(141, Ordering::SeqCst);
    assert!(matches!(
        materialize(&store, &stage, 32, &unmaterialized, &payload),
        Err(Error::Busy)
    ));
    let missing = Ticket::parse(&unmaterialized, &store.pin(), &store.metrics)?
        .fields()
        .association();
    assert!(matches!(
        call(&store, &sponsor, 3, 49, &protect_body(10000, &[missing])?),
        Err(Error::MissingObject)
    ));
    assert!(matches!(
        call(
            &store,
            &stage,
            3,
            50,
            &protect_body(10000, &[association.clone()])?
        ),
        Err(Error::Denied)
    ));
    assert_eq!(accounting(&store)?, before);
    let body = protect_body(10000, &[association.clone()])?;
    let protected = call(&store, &sponsor, 3, 50, &body)?;
    let parsed = Protected::parse(&protected, &store.pin(), &store.metrics)?;
    assert_eq!(parsed.fields().admitted_at, 141);
    assert_eq!(parsed.fields().recorded_at, 141);
    assert_eq!(
        parsed.fields().charge,
        cost(set_units(&[association])?, 141, 10000)?
    );
    assert!(matches!(parsed.current_at(140), Err(Error::Denied)));
    assert!(parsed.current_at(141).is_ok());
    let after = accounting(&store)?;
    assert_eq!(
        (after[3], after[4], after[5], after[6], after[7]),
        (0, 0, 1, 1, 64)
    );
    assert_eq!(after[8], parsed.fields().charge);
    assert_eq!(
        (after[0], after[10], after[11]),
        (before[0], before[10], before[11])
    );
    assert!(
        store.required(
            &key(b'V', &[&stage.fields().grant, &[31; 32]]),
            TICKET_LEN + 16
        )?[..TICKET_LEN]
            == ticket
    );
    assert!(store.association(&[41; 32])?.0.bytes() == receipt.bytes());
    clock.0.store(150, Ordering::SeqCst);
    assert_eq!(call(&store, &sponsor, 3, 50, &body)?, protected);
    assert_eq!(accounting(&store)?, after);
    drop(store);
    let reopened = Store::open_with_clock(
        &temp.0.join("namespace"),
        Arc::new(Metrics::default()),
        clock,
    )?;
    reopened.audit_inner()?;
    assert_eq!(call(&reopened, &sponsor, 3, 50, &body)?, protected);
    // A fabricated late materialization is still corruption, not completion.
    let k = key(b'V', &[&stage.fields().grant, &[31; 32]]);
    let mut corrupted = reopened.required(&k, TICKET_LEN + 16)?;
    corrupted[TICKET_LEN..TICKET_LEN + 8].copy_from_slice(&140u64.to_be_bytes());
    let mut batch = WriteBatch::default();
    batch.put(k, corrupted);
    reopened
        .db
        .write_opt(batch, &durability())
        .map_err(|_| Error::StorageUnavailable)?;
    assert!(matches!(
        reopened.audit_inner(),
        Err(Error::IntegrityFailure)
    ));
    drop(reopened);
    Ok(())
}

#[test]
fn timely_completion_still_requires_current_funding_and_admission() -> Result<()> {
    let (_temp, store, clock, provisioned) = fixture(Policy::laboratory([3; 32], [4; 32]))?;
    let stage = permission(&provisioned, 1)?;
    let sponsor = permission(&provisioned, 2)?;
    let payload = vec![22; 64];
    let ticket = reserve(&store, &stage, 31, &payload)?;
    clock.0.store(101, Ordering::SeqCst);
    let raw = materialize(&store, &stage, 31, &ticket, &payload)?;
    let receipt = Receipt::verify(
        &raw,
        &store.pin(),
        &store.config.namespace,
        &[41; 32],
        &store.metrics,
    )?;
    let association = Association::from_receipt(&receipt);
    let before = accounting(&store)?;
    clock.0.store(141, Ordering::SeqCst);
    assert!(cost(set_units(&[association.clone()])?, 141, 1000)? > provisioned.policy.prepaid);
    assert!(matches!(
        call(
            &store,
            &sponsor,
            3,
            50,
            &protect_body(1000, &[association.clone()])?
        ),
        Err(Error::Busy)
    ));
    assert_eq!(accounting(&store)?, before);
    assert!(
        store
            .read(
                &key(b'P', &[&sponsor.fields().grant, &[50; 32]]),
                MAX_PROTECTED
            )?
            .is_none()
    );
    clock
        .0
        .store(provisioned.policy.new_admission_until, Ordering::SeqCst);
    assert!(matches!(
        call(&store, &sponsor, 3, 51, &protect_body(600, &[association])?),
        Err(Error::Busy)
    ));
    assert_eq!(accounting(&store)?[8], before[8]);
    assert!(
        store
            .read(
                &key(b'P', &[&sponsor.fields().grant, &[51; 32]]),
                MAX_PROTECTED
            )?
            .is_none()
    );
    store.audit_inner()?;
    Ok(())
}
