//! Disposable genuine-provider checks; no retained financial/runtime inputs.
use super::*;
use crate::{Node, admission as a, catalog as c, journal as j, protocol as p};
use std::{
    io::{Read, Write},
    os::unix::{fs::DirBuilderExt, net::UnixStream},
    path::PathBuf,
    sync::atomic::AtomicBool,
    thread,
    time::Duration,
};
struct Clock;
impl a::Clock for Clock {
    fn seconds(&self) -> Result<u64> {
        Ok(100)
    }
}
struct Fixture {
    root: PathBuf,
    metrics: Arc<Metrics>,
    read: Capability,
    write: Capability,
    pin: Pin,
    objects: Vec<Id>,
    payloads: Vec<Vec<u8>>,
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}
impl Fixture {
    fn new(lengths: &[usize]) -> Result<(Self, Store)> {
        let mut random = [0; 8];
        getrandom::fill(&mut random).map_err(|_| Error::StorageUnavailable)?;
        let root = std::env::temp_dir().join(format!(
            "pndr-get-batch-{}-{}",
            std::process::id(),
            u64::from_be_bytes(random)
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        let metrics = Arc::new(Metrics::default());
        let namespace = [2; 32];
        let policy = a::Policy::s28_local([3; 32], [4; 32], 100)?;
        let stage = [5; 32];
        let sponsor = [6; 32];
        let lane_id = [10; 32];
        let grants = [(1, stage), (2, [7; 32])]
            .into_iter()
            .map(|(right, id)| Grant {
                capacity: Capacity::S28LocalV1,
                namespace,
                id,
                right,
                max_object: p::MAX_OBJECT as u32,
                max_bytes: 64 * 1024 * 1024,
                max_objects: 16,
                generation: 1,
            })
            .collect();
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
        let (funded, _, _) = Store::provision_journal_service(
            &root.join("namespace"),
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
            j::LaneFields {
                lane: lane_id,
                config: Capacity::S28LocalV1.config_binding(
                    namespace,
                    policy.account,
                    policy.id,
                    lane_id,
                ),
                writer_generation: 1,
                writer_session: [11; 32],
                writer_grant: [12; 32],
                read_grant: [13; 32],
                recovery_grant: [14; 32],
            },
            Some(&[17; 32]),
            metrics.clone(),
        )?;
        let store =
            Store::open_with_clock(&root.join("namespace"), metrics.clone(), Arc::new(Clock))?;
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
        let mut objects = Vec::new();
        let mut payloads = Vec::new();
        for (index, &length) in lengths.iter().enumerate() {
            let object = [31 + index as u8; 32];
            let request = [41 + index as u8; 32];
            let payload = vec![21 + index as u8; length];
            let call = |op, body: &[u8], request| {
                store.handle10(
                    &a::Header10 {
                        op,
                        permission: if op == 3 {
                            protect.clone()
                        } else {
                            reserve.clone()
                        },
                        request,
                        length: body.len(),
                    },
                    body,
                )
            };
            let mut ticket = call(
                1,
                &a::reserve_body(object, length as u32, p::hash(&payload, &metrics), 140),
                request,
            )?;
            ticket.extend(&payload);
            let receipt = call(2, &ticket, request)?;
            let receipt =
                Receipt::verify(&receipt, &funded.legacy.pin, &namespace, &object, &metrics)?;
            let member = a::Association::from_receipt(&receipt);
            call(
                3,
                &a::protect_body(policy.max_funded_until, &[member])?,
                [51 + index as u8; 32],
            )?;
            objects.push(object);
            payloads.push(payload);
        }
        Ok((
            Self {
                root,
                metrics,
                read: funded.legacy.capabilities[1].clone(),
                write: funded.legacy.capabilities[0].clone(),
                pin: funded.legacy.pin,
                objects,
                payloads,
            },
            store,
        ))
    }
    fn requests(&self) -> Result<Vec<p::Header>> {
        self.objects
            .iter()
            .enumerate()
            .map(|(i, object)| {
                Ok(p::Header {
                    op: 2,
                    capability: self.read.clone(),
                    request: [71 + i as u8; 32],
                    object: *object,
                    length: 0,
                })
            })
            .collect()
    }
    fn wire(&self) -> Result<(Zeroizing<Vec<u8>>, Vec<Id>)> {
        let queries: Vec<_> = (0..self.objects.len())
            .map(|i| [71 + i as u8; 32])
            .collect();
        let inner: Vec<_> = self
            .objects
            .iter()
            .zip(&queries)
            .map(|(o, q)| p::request(2, &self.read, *q, *o, &[]))
            .collect::<Result<_>>()?;
        Ok((p::get_batch_request(&inner)?, queries))
    }
}
fn exchange(socket: &Path, request: &[u8]) -> Result<Vec<u8>> {
    let mut stream = UnixStream::connect(socket).map_err(|_| Error::StorageUnavailable)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .write_all(request)
        .map_err(|_| Error::StorageUnavailable)?;
    let mut length = [0; 4];
    stream
        .read_exact(&mut length)
        .map_err(|_| Error::StorageUnavailable)?;
    let n = u32::from_be_bytes(length) as usize;
    if n + 4 > p::GET_BATCH_MAX_RESPONSE {
        return Err(Error::Invalid);
    }
    let mut out = length.to_vec();
    out.resize(n + 4, 0);
    stream
        .read_exact(&mut out[4..])
        .map_err(|_| Error::StorageUnavailable)?;
    Ok(out)
}
#[test]
fn current_s28_signed_reads_reply_after_handler_work_without_widening_default() -> Result<()> {
    let (f, store) = Fixture::new(&[64])?;
    let catalog = crate::laboratory::catalog_from_config(
        &f.root.join("namespace"),
        &store.config.funded.as_ref().ok_or(Error::Invalid)?.policy,
        f.pin.clone(),
        f.read.clone(),
        &f.metrics,
    )?;
    let oracle = store.test_oracle()?;
    drop(store);
    let (batch, queries) = f.wire()?;
    let single = p::request(2, &f.read, queries[0], f.objects[0], &[])?;
    for enabled in [false, true] {
        let mut node = Node::open_with_clock(
            &f.root.join("namespace"),
            f.metrics.clone(),
            Arc::new(Clock),
        )?;
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let fail = Arc::new(AtomicBool::new(false));
        let (hook_calls, hook_fail) = (calls.clone(), fail.clone());
        node.set_hook(Arc::new(move |stage| {
            if stage == crate::Stage::BeforeWork {
                hook_calls.fetch_add(1, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(2100));
                if hook_fail.load(Ordering::SeqCst) {
                    return Err(Error::PersistenceUncertain);
                }
            }
            Ok(())
        }));
        let test_store = node.test_store();
        let socket = f.root.join("namespace/m.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let run = stop.clone();
        let child = thread::spawn(move || {
            if enabled {
                node.serve_current_s28_batches(run)
            } else {
                node.serve(run)
            }
        });
        let result = (|| -> Result<()> {
            if !enabled {
                let denied = exchange(&socket, &batch)?;
                assert_eq!(
                    denied.as_slice(),
                    p::response(0, &[0; 32], Err(Error::Denied)).as_slice()
                );
                assert_eq!(calls.load(Ordering::SeqCst), 0);
                let deadlines = f.metrics.snapshot()[metric::DEADLINE];
                assert_eq!(exchange(&socket, &single), Err(Error::StorageUnavailable));
                assert_eq!(calls.load(Ordering::SeqCst), 1);
                assert!(f.metrics.snapshot()[metric::DEADLINE] > deadlines);
                return Ok(());
            }
            let raw = exchange(&socket, &single)?;
            let (_, payload) = p::verify_get(
                &raw,
                &queries[0],
                &f.read.grant().namespace,
                &f.objects[0],
                &f.pin,
                &f.metrics,
            )?;
            assert_eq!(payload, f.payloads[0]);
            let raw = exchange(&socket, &batch)?;
            let values = p::verify_get_batch(
                &raw,
                &queries,
                &f.read.grant().namespace,
                &f.objects,
                &f.pin,
                &f.metrics,
            )?;
            assert_eq!(values[0].1, f.payloads[0]);
            let challenge = [81; 32];
            let head_raw = exchange(&socket, &c::request(1, catalog.discover(), challenge, &[])?)?;
            let head_body = c::response_body(&head_raw, 1, &challenge)?;
            let head = c::Head::verify(head_body, &catalog, &challenge, &f.metrics)?;
            let mut verifier =
                c::Verifier::begin(catalog.clone(), head_body, challenge, None, &f.metrics)
                    .map_err(|_| Error::Invalid)?;
            let query = [82; 32];
            let limit = catalog.discover().max_page();
            let raw = exchange(
                &socket,
                &c::request(2, catalog.discover(), query, &c::page_body(&head, 0, limit))?,
            )?;
            verifier
                .accept(c::response_body(&raw, 2, &query)?, query, limit, &f.metrics)
                .map_err(|_| Error::Invalid)?;
            let prefix = verifier.finish().map_err(|_| Error::Invalid)?;
            assert_eq!(prefix.objects().len(), 1);
            assert_eq!(prefix.retained_sets().len(), 1);
            assert_eq!(calls.load(Ordering::SeqCst), 4);
            // A handler's class8 remains a complete protocol response, rather
            // than becoming an indistinguishable EOF during the reply write.
            fail.store(true, Ordering::SeqCst);
            let raw = exchange(&socket, &single)?;
            assert!(matches!(
                p::verify_get(
                    &raw,
                    &queries[0],
                    &f.read.grant().namespace,
                    &f.objects[0],
                    &f.pin,
                    &f.metrics,
                ),
                Err(Error::PersistenceUncertain)
            ));
            fail.store(false, Ordering::SeqCst);
            let mut foreign = f.read.grant().clone();
            foreign.namespace = [223; 32];
            let foreign = test_store.test_capability(foreign)?;
            let lookups = f.metrics.snapshot()[metric::LOOKUP];
            let raw = exchange(
                &socket,
                &p::request(2, &foreign, queries[0], f.objects[0], &[])?,
            )?;
            assert_eq!(
                raw.as_slice(),
                p::response(0, &[0; 32], Err(Error::Denied)).as_slice()
            );
            assert_eq!(calls.load(Ordering::SeqCst), 5);
            assert_eq!(f.metrics.snapshot()[metric::LOOKUP], lookups);
            assert_eq!(test_store.test_oracle()?, oracle);
            Ok(())
        })();
        stop.store(true, Ordering::SeqCst);
        child.join().map_err(|_| Error::Invalid)??;
        result?;
    }
    Ok(())
}
#[test]
fn get_batch_one_fresh_audit_equivalent_singles_and_preserves_accounting() -> Result<()> {
    let (f, store) = Fixture::new(&[64, 65, 66])?;
    let requests = f.requests()?;
    let oracle = store.test_oracle()?;
    let before = f.metrics.snapshot_s11();
    let values = store.get_batch(&requests)?;
    let after = f.metrics.snapshot_s11();
    assert_eq!(after[metric::CAT_AUDIT] - before[metric::CAT_AUDIT], 1);
    assert_eq!(after[metric::READBACK] - before[metric::READBACK], 6);
    assert_eq!(after[metric::WAL_BARRIER] - before[metric::WAL_BARRIER], 1);
    let raw = p::get_batch_response(&requests, Ok(values))?;
    let queries: Vec<_> = requests.iter().map(|r| r.request).collect();
    let values = p::verify_get_batch(
        &raw,
        &queries,
        &f.read.grant().namespace,
        &f.objects,
        &f.pin,
        &f.metrics,
    )?;
    let before = f.metrics.snapshot_s11();
    for (index, (receipt, bytes)) in values.iter().enumerate() {
        let (single, single_bytes) = store.get(&f.read, f.objects[index])?;
        assert_eq!(receipt.bytes(), single.bytes());
        assert_eq!(bytes, &single_bytes);
        assert_eq!(bytes, &f.payloads[index]);
    }
    let after = f.metrics.snapshot_s11();
    assert_eq!(after[metric::CAT_AUDIT] - before[metric::CAT_AUDIT], 3);
    assert_eq!(after[metric::READBACK] - before[metric::READBACK], 12);
    assert_eq!(after[metric::WAL_BARRIER] - before[metric::WAL_BARRIER], 3);
    assert_eq!(store.test_oracle()?, oracle);
    Ok(())
}
#[test]
fn get_batch_denied_missing_duplicate_and_aggregate_refuse_whole_response() -> Result<()> {
    let (f, store) = Fixture::new(&[64, 65])?;
    let oracle = store.test_oracle()?;
    let before = f.metrics.snapshot();
    let mut requests = f.requests()?;
    requests[1].capability = f.write.clone();
    assert!(matches!(store.get_batch(&requests), Err(Error::Denied)));
    assert_eq!(f.metrics.snapshot()[metric::LOOKUP], before[metric::LOOKUP]);
    let mut foreign = f.read.grant().clone();
    foreign.namespace = [201; 32];
    requests[1].capability = store.test_capability(foreign)?;
    assert!(matches!(store.get_batch(&requests), Err(Error::Denied)));
    requests = f.requests()?;
    requests[1].object = requests[0].object;
    assert!(matches!(store.get_batch(&requests), Err(Error::Invalid)));
    requests = f.requests()?;
    requests[1].object = [204; 32];
    let result = store.get_batch(&requests);
    assert!(matches!(result, Err(Error::MissingObject)));
    let raw = p::get_batch_response(&requests, result)?;
    assert_eq!(raw.len(), 16);
    assert!(matches!(
        p::verify_get_batch(
            &raw,
            &requests.iter().map(|r| r.request).collect::<Vec<_>>(),
            &f.read.grant().namespace,
            &requests.iter().map(|r| r.object).collect::<Vec<_>>(),
            &f.pin,
            &f.metrics
        ),
        Err(Error::MissingObject)
    ));
    assert_eq!(store.test_oracle()?, oracle);
    // A real independently provisioned legacy namespace cannot opt into the
    // new helper, even with its own valid registered READ capability.
    let legacy_root = f.root.join("legacy");
    let legacy = Store::provision(
        &legacy_root,
        [1; 32],
        [3; 32],
        Limits::default(),
        [(1, [4; 32]), (2, [5; 32])]
            .into_iter()
            .map(|(right, id)| Grant {
                capacity: Capacity::Legacy,
                namespace: [3; 32],
                id,
                right,
                max_object: 65536,
                max_bytes: 1048576,
                max_objects: 64,
                generation: 1,
            })
            .collect(),
        f.metrics.clone(),
    )?;
    let legacy_store = Store::open(&legacy_root, f.metrics.clone())?;
    let lookups = f.metrics.snapshot()[metric::LOOKUP];
    assert!(matches!(
        legacy_store.get_batch(&[p::Header {
            op: 2,
            capability: legacy.capabilities[1].clone(),
            request: [5; 32],
            object: [6; 32],
            length: 0
        }]),
        Err(Error::Denied)
    ));
    assert_eq!(f.metrics.snapshot()[metric::LOOKUP], lookups);
    // Serving-mode opt-in alone cannot move a legacy signed GET onto the
    // current-S28 reply boundary.
    legacy_store.put(&legacy.capabilities[0], [71; 32], [72; 32], b"legacy")?;
    drop(legacy_store);
    let mut node = Node::open(&legacy_root, f.metrics.clone())?;
    node.set_hook(Arc::new(|stage| {
        if stage == crate::Stage::BeforeWork {
            thread::sleep(Duration::from_millis(2100));
        }
        Ok(())
    }));
    let stop = Arc::new(AtomicBool::new(false));
    let run = stop.clone();
    let child = thread::spawn(move || node.serve_current_s28_batches(run));
    let deadlines = f.metrics.snapshot()[metric::DEADLINE];
    let result = exchange(
        &legacy_root.join("m.sock"),
        &p::request(2, &legacy.capabilities[1], [73; 32], [72; 32], &[])?,
    );
    stop.store(true, Ordering::SeqCst);
    child.join().map_err(|_| Error::Invalid)??;
    assert_eq!(result, Err(Error::StorageUnavailable));
    assert!(f.metrics.snapshot()[metric::DEADLINE] > deadlines);
    assert!(p::get_batch_response_length(&[p::MAX_OBJECT as u32]).is_err());
    assert!(p::get_batch_response_length(&[1; 9]).is_err());
    let (large, large_store) = Fixture::new(&[4 * 1024 * 1024, 4 * 1024 * 1024])?;
    let oracle = large_store.test_oracle()?;
    assert!(matches!(
        large_store.get_batch(&large.requests()?),
        Err(Error::Invalid)
    ));
    assert_eq!(large_store.test_oracle()?, oracle);
    Ok(())
}
#[test]
fn get_batch_real_opt_in_server_and_strict_order_framing() -> Result<()> {
    let (f, store) = Fixture::new(&[64, 65])?;
    drop(store);
    let (wire, queries) = f.wire()?;
    for enabled in [false, true] {
        let node = Node::open_with_clock(
            &f.root.join("namespace"),
            f.metrics.clone(),
            Arc::new(Clock),
        )?;
        let test_store = node.test_store();
        let socket = f.root.join("namespace/m.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let thread_stop = stop.clone();
        let child = thread::spawn(move || {
            if enabled {
                node.serve_current_s28_batches(thread_stop)
            } else {
                node.serve(thread_stop)
            }
        });
        let raw = exchange(&socket, &wire)?;
        if enabled {
            let values = p::verify_get_batch(
                &raw,
                &queries,
                &f.read.grant().namespace,
                &f.objects,
                &f.pin,
                &f.metrics,
            )?;
            assert_eq!(values.len(), 2);
            assert_eq!(values[1].1, f.payloads[1]);
            // Missing final member returns one whole error, never an earlier
            // successful object's frame. Wrong registered scope grants no reads.
            let missing_object = [222; 32];
            let missing_requests = vec![
                p::request(2, &f.read, queries[0], f.objects[0], &[])?,
                p::request(2, &f.read, queries[1], missing_object, &[])?,
            ];
            let missing_wire = p::get_batch_request(&missing_requests)?;
            let missing_raw = exchange(&socket, &missing_wire)?;
            assert_eq!(missing_raw.len(), 16);
            assert!(matches!(
                p::verify_get_batch(
                    &missing_raw,
                    &queries,
                    &f.read.grant().namespace,
                    &[f.objects[0], missing_object],
                    &f.pin,
                    &f.metrics
                ),
                Err(Error::MissingObject)
            ));
            let mut foreign_fields = f.read.grant().clone();
            foreign_fields.namespace = [223; 32];
            let foreign = test_store.test_capability(foreign_fields)?;
            let denied_wire =
                p::get_batch_request(&[p::request(2, &foreign, queries[0], f.objects[0], &[])?])?;
            let lookups = f.metrics.snapshot()[metric::LOOKUP];
            let denied_raw = exchange(&socket, &denied_wire)?;
            assert_eq!(
                denied_raw.as_slice(),
                p::response(0, &[0; 32], Err(Error::Denied)).as_slice()
            );
            assert_eq!(f.metrics.snapshot()[metric::LOOKUP], lookups);
            let mut profile_wire = wire.to_vec();
            profile_wire[13] ^= 1;
            let profile_raw = exchange(&socket, &profile_wire)?;
            assert_eq!(
                profile_raw.as_slice(),
                p::response(0, &[0; 32], Err(Error::Denied)).as_slice()
            );
            let mut wrong = queries.clone();
            wrong.swap(0, 1);
            assert!(
                p::verify_get_batch(
                    &raw,
                    &wrong,
                    &f.read.grant().namespace,
                    &f.objects,
                    &f.pin,
                    &f.metrics
                )
                .is_err()
            );
            let mut trailing = raw.clone();
            trailing.push(0);
            assert!(
                p::verify_get_batch(
                    &trailing,
                    &queries,
                    &f.read.grant().namespace,
                    &f.objects,
                    &f.pin,
                    &f.metrics
                )
                .is_err()
            );
            let mut missing = raw;
            missing.truncate(missing.len() - 1);
            assert!(
                p::verify_get_batch(
                    &missing,
                    &queries,
                    &f.read.grant().namespace,
                    &f.objects,
                    &f.pin,
                    &f.metrics
                )
                .is_err()
            );
        } else {
            assert_eq!(
                raw.as_slice(),
                p::response(0, &[0; 32], Err(Error::Denied)).as_slice()
            );
        }
        if enabled {
            // Corrupt only this disposable provider while quiescent, then use
            // the real next connection: no successful audit survives the batch.
            let _guard = test_store
                .write
                .lock()
                .map_err(|_| Error::StorageUnavailable)?;
            test_store
                .db
                .put_opt(
                    key(b'O', &[&f.read.grant().namespace, &f.objects[1]]),
                    vec![254; 65],
                    &durability(),
                )
                .map_err(|_| Error::PersistenceUncertain)?;
            drop(_guard);
            let corrupt = exchange(&socket, &wire)?;
            assert!(matches!(
                p::verify_get_batch(
                    &corrupt,
                    &queries,
                    &f.read.grant().namespace,
                    &f.objects,
                    &f.pin,
                    &f.metrics
                ),
                Err(Error::IntegrityFailure)
            ));
        }
        stop.store(true, Ordering::SeqCst);
        child.join().unwrap()?;
    }
    let mut header = [0; p::GET_BATCH_FIXED];
    header.copy_from_slice(&wire[4..4 + p::GET_BATCH_FIXED]);
    assert!(p::parse_get_batch_header(wire.len() - 4, &header).is_ok());
    header[9] ^= 1;
    assert!(p::parse_get_batch_header(wire.len() - 4, &header).is_err());
    header[9] ^= 1;
    header[41..43].copy_from_slice(&9u16.to_be_bytes());
    assert!(p::parse_get_batch_header(wire.len() - 4, &header).is_err());
    Ok(())
}
#[test]
fn get_batch_fresh_corruption_never_reuses_prior_success() -> Result<()> {
    let (f, store) = Fixture::new(&[64, 65])?;
    let requests = f.requests()?;
    assert_eq!(store.get_batch(&requests)?.len(), 2);
    let changed = key(b'O', &[&f.read.grant().namespace, &f.objects[1]]);
    store
        .db
        .put_opt(changed, vec![255; 65], &durability())
        .map_err(|_| Error::PersistenceUncertain)?;
    assert!(matches!(
        store.get_batch(&requests),
        Err(Error::IntegrityFailure)
    ));
    assert!(matches!(
        store.get_batch(&requests),
        Err(Error::StorageUnavailable)
    ));
    Ok(())
}
