//! Genuine disposable receipt retention; no network or financial operation.
use super::*;
use crate::{admission as a, catalog as c, journal as j, protocol as p};
use std::{os::unix::fs::DirBuilderExt, path::PathBuf};

struct Clock;
impl a::Clock for Clock {
    fn seconds(&self) -> Result<u64> {
        Ok(100)
    }
}
struct Temp(PathBuf);
impl Drop for Temp {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn fixture(
    root: &Path,
    profile: MigrationProfile,
    local_slot: u8,
) -> Result<(Store, MigrationCredentials, Vec<Vec<u8>>)> {
    let metrics = Arc::new(Metrics::default());
    let network = [1; 32];
    let namespace = [2; 32];
    let policy = a::Policy::s28_local([3; 32], [4; 32], 100)?;
    let stage = [5; 32];
    let lane = [10; 32];
    let grants = [(1, stage), (2, [7; 32])]
        .into_iter()
        .map(|(right, id)| p::Grant {
            capacity: publication::wire::Capacity::S28LocalV1,
            namespace,
            id,
            right,
            max_object: publication::wire::S28Local::MAX_OBJECT_BYTES as u32,
            max_bytes: 64 * 1024 * 1024,
            max_objects: 16,
            generation: 1,
        })
        .collect();
    let permissions = [
        (1, stage, [0; 32]),
        (2, [6; 32], [0; 32]),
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
    let (funded, enrolled, _) = Store::provision_journal_service(
        root,
        network,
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
            lane,
            config: publication::wire::Capacity::S28LocalV1.config_binding(
                namespace,
                policy.account,
                policy.id,
                lane,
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
    let store = Store::open_with_clock(root, metrics.clone(), Arc::new(Clock))?;
    let peers = (18..=20)
        .map(|seed| p::ServiceSigner::from_seed(&[seed; 32], network, metrics.clone()))
        .collect::<Result<Vec<_>>>()?;
    let mut original = [1; 160];
    original[..32].copy_from_slice(&network);
    let enrollment = wire::Enrollment {
        capacity: publication::wire::Capacity::S28LocalV1,
        original,
        network,
        directory_key: ed25519_dalek::SigningKey::from_bytes(&[21; 32])
            .verifying_key()
            .to_bytes(),
        domains: std::array::from_fn(|slot| {
            let pin = if slot == usize::from(local_slot) {
                store.pin()
            } else {
                peers[if slot < usize::from(local_slot) {
                    slot
                } else {
                    slot - 1
                }]
                .pin
                .clone()
            };
            publication::wire::Domain {
                service: *pin.service(),
                key: *pin.public_key(),
                enrollment: if slot == usize::from(local_slot) {
                    enrolled.identity(&metrics)
                } else {
                    [31 + slot as u8; 32]
                },
            }
        }),
        namespaces: std::array::from_fn(|slot| {
            if slot == usize::from(local_slot) {
                namespace
            } else {
                [22 + slot as u8; 32]
            }
        }),
        initial_slots: [0, 1],
        retention_until: 10000,
        initial_native: publication::wire::NativeBinding {
            parent: [0; 32],
            head: [41; 32],
            private_manifest: [42; 32],
            public_record: [43; 32],
            command: [44; 32],
            command_kind: 1,
            archive_digest: [45; 32],
            archive_length: 1,
        },
        initial_writer_generation: 1,
        initial_session: [11; 32],
    };
    store.require_original_catalog_delivery()?;
    let credentials = store.enroll_migration(&enrollment, local_slot, profile)?;
    assert_eq!(
        store.require_original_catalog_delivery(),
        Err(Error::Denied)
    );
    let reserve = funded
        .permissions
        .iter()
        .find(|p| p.fields().right == 1)
        .ok_or(Error::Invalid)?;
    let mut receipts = Vec::new();
    for index in 0..3u8 {
        let payload = vec![51 + index; 64];
        if index < 2 && local_slot == 0 {
            let request = [61 + index; 32];
            let call = |op, body: &[u8]| {
                store.handle10(
                    &a::Header10 {
                        op,
                        permission: reserve.clone(),
                        request,
                        length: body.len(),
                    },
                    body,
                )
            };
            let mut materialize = call(
                1,
                &a::reserve_body(
                    [71 + index; 32],
                    payload.len() as u32,
                    p::hash(&payload, &metrics),
                    140,
                ),
            )?;
            materialize.extend(&payload);
            call(2, &materialize)?;
        }
        receipts.push(
            peers[if local_slot > 1 { 1 } else { 0 }]
                .receipt(p::ReceiptFields {
                    namespace: enrollment.namespaces[1],
                    put_grant: [81; 32],
                    put_request: [91 + index; 32],
                    object: [101 + index; 32],
                    length: payload.len() as u32,
                    digest: p::hash(&payload, &metrics),
                    sequence: u64::from(index) + 1,
                    generation: 1,
                })?
                .bytes()
                .to_vec(),
        );
    }
    Ok((store, credentials, receipts))
}

fn batch(store: &Store, credentials: &MigrationCredentials, receipts: &[&[u8]]) -> Result<Vec<u8>> {
    let mut body = (receipts.len() as u16).to_be_bytes().to_vec();
    for raw in receipts {
        blob(&mut body, raw)?;
    }
    store.handle13(
        &Header13 {
            op: RETAIN_ASSOCIATIONS,
            capability: credentials.maintenance.clone(),
            query: [111; 32],
            length: body.len(),
        },
        &body,
    )
}

#[test]
fn s30_receipt_batch_is_atomic_durable_and_reaudits_exact_retries() -> Result<()> {
    let mut suffix = [0; 8];
    getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
    let temp = Temp(std::env::temp_dir().join(format!(
        "pndr-retain-batch-{}-{}",
        std::process::id(),
        u64::from_be_bytes(suffix),
    )));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&temp.0)
        .map_err(|_| Error::StorageUnavailable)?;
    let root = temp.0.join("namespace");
    let (store, credentials, receipts) = fixture(
        &root,
        MigrationProfile {
            metadata_bytes: 65536,
            metadata_records: 64,
        },
        0,
    )?;
    let key = |raw: &[u8]| mk(35, &wire::digest(raw));
    let mut bad = receipts[1].clone();
    *bad.last_mut().ok_or(Error::Invalid)? ^= 1;
    assert!(batch(&store, &credentials, &[&receipts[0], &bad]).is_err());
    assert!(matches!(
        batch(&store, &credentials, &[&receipts[0], &receipts[2]]),
        Err(Error::Denied)
    ));
    for receipt in &receipts {
        assert!(store.read(&key(receipt), 318)?.is_none());
    }
    assert!(matches!(
        batch(&store, &credentials, &[&receipts[0], &receipts[0]]),
        Err(Error::Invalid)
    ));
    assert!(matches!(
        batch(&store, &credentials, &[]),
        Err(Error::Invalid)
    ));
    let mut old = Vec::new();
    blob(&mut old, &receipts[0])?;
    assert!(matches!(
        store.handle13(
            &Header13 {
                op: RETAIN_ASSOCIATIONS,
                capability: credentials.maintenance.clone(),
                query: [112; 32],
                length: old.len(),
            },
            &old
        ),
        Err(Error::Invalid)
    ));
    assert!(batch(&store, &credentials, &[&receipts[0], &receipts[1]])?.is_empty());
    drop(store);
    let store = Store::open_with_clock(&root, Arc::new(Metrics::default()), Arc::new(Clock))?;
    for receipt in &receipts[..2] {
        assert!(store.read(&key(receipt), 318)?.as_deref() == Some(receipt.as_slice()));
    }
    let before = store.migration_spent()?;
    assert!(batch(&store, &credentials, &[&receipts[1], &receipts[0]])?.is_empty());
    assert_eq!(store.migration_spent()?, before);
    let mut corrupted = receipts[0].clone();
    corrupted[0] ^= 1;
    let mut change = WriteBatch::default();
    change.put(key(&receipts[0]), &corrupted);
    store
        .db
        .write_opt(change, &durability())
        .map_err(|_| Error::StorageUnavailable)?;
    assert!(matches!(
        batch(&store, &credentials, &[&receipts[0], &receipts[1]]),
        Err(Error::IntegrityFailure)
    ));
    drop(store);
    Ok(())
}

#[test]
fn s30_one_live_migration_growth_fits_without_reserving_it_twice() -> Result<()> {
    let mut suffix = [0; 8];
    getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
    let temp = Temp(std::env::temp_dir().join(format!(
        "pndr-single-growth-{}-{}",
        std::process::id(),
        u64::from_be_bytes(suffix),
    )));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&temp.0)
        .map_err(|_| Error::StorageUnavailable)?;
    let (store, _, _) = fixture(
        &temp.0.join("namespace"),
        MigrationProfile::for_capacity(publication::wire::Capacity::S28LocalV1),
        0,
    )?;
    let scope = [117; 32];
    let row = store.migration_row_plan(scope, 1, 2100)?;
    assert!(row.base + row.growth <= MAX_ROWS as u64);
    assert!(row.base + 2 * row.growth > MAX_ROWS as u64);
    let mut batch = WriteBatch::default();
    batch.put(mk(46, &scope), row.encode());
    store.migration_write(batch)?;
    store.audit_inner()?;
    let mut parallel = WriteBatch::default();
    parallel.put(
        mk(46, &[118; 32]),
        RowEnvelope {
            mode: 1,
            finished: false,
            base: row.base,
            growth: 1,
        }
        .encode(),
    );
    assert!(matches!(store.migration_write(parallel), Err(Error::Busy)));
    assert!(store.read(&mk(46, &[118; 32]), 18)?.is_none());
    let mut finish = WriteBatch::default();
    store.migration_finish_rows(&mut finish, scope, 1)?;
    store.migration_write(finish)?;
    // A subsequent operation must still reserve from its real current base.
    let next_scope = [119; 32];
    let next = store.migration_row_plan(next_scope, 1, MAX_ROWS as u64)?;
    let mut oversized = WriteBatch::default();
    oversized.put(mk(46, &next_scope), next.encode());
    assert!(matches!(store.migration_write(oversized), Err(Error::Busy)));
    assert!(store.read(&mk(46, &next_scope), 18)?.is_none());
    // Actual profile overflow also refuses without a live envelope or partial rows.
    let mut overflow = WriteBatch::default();
    for index in 0..=MAX_ROWS {
        let mut id = [141; 32];
        id[..8].copy_from_slice(&(index as u64).to_be_bytes());
        overflow.put(mk(42, &id), [142u8; 32]);
    }
    assert!(matches!(store.migration_write(overflow), Err(Error::Busy)));
    let mut first = [141; 32];
    first[..8].copy_from_slice(&0u64.to_be_bytes());
    assert!(store.read(&mk(42, &first), 32)?.is_none());
    store.audit_inner()?;
    Ok(())
}

#[test]
fn s30_discovery_floor_requires_actual_signed_reservation_capacity() -> Result<()> {
    use ed25519_dalek::{Signer, SigningKey};
    let mut suffix = [0; 8];
    getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
    let temp = Temp(std::env::temp_dir().join(format!(
        "pndr-discovery-floor-{}-{}",
        std::process::id(),
        u64::from_be_bytes(suffix),
    )));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&temp.0)
        .map_err(|_| Error::StorageUnavailable)?;
    let full = MigrationProfile::for_capacity(publication::wire::Capacity::S28LocalV1);
    for (case, profile, objects, success) in [
        ("valid", full, 2, true),
        (
            "short-profile",
            MigrationProfile {
                metadata_records: 1800,
                ..full
            },
            2,
            false,
        ),
        ("short-grants", full, 32, false),
    ] {
        let (store, credentials, _) = fixture(&temp.0.join(case), profile, 2)?;
        let enrollment = store.migration_config()?.ok_or(Error::Invalid)?.enrollment;
        let authority = SigningKey::from_bytes(&[21; 32]);
        let roster = pndr_directory::Roster {
            network: enrollment.network,
            directory_key: enrollment.directory_key,
            generation: 1,
            not_before: 50,
            expires_at: 200,
            services: std::array::from_fn(|slot| pndr_directory::Descriptor {
                slot: slot as u8,
                service: enrollment.domains[slot].service,
                public_key: enrollment.domains[slot].key,
                protocol: pndr_directory::MAILBOX_PROTOCOL,
                suite: pndr_directory::ED25519_SHA256_SUITE,
                operator: "local".into(),
                failure_domain: format!("logical-{slot}"),
                endpoint: format!("bootstrap-{slot}"),
                limits: pndr_directory::Limits {
                    objects: 256,
                    bytes: 128 * 1024 * 1024 + 512 * 1024,
                    object_bytes: 8 * 1024 * 1024,
                    catalog_records: FINITE_IMPORT_RECORDS,
                    control_records: FINITE_IMPORT_RECORDS,
                    migration_records: FINITE_IMPORT_RECORDS,
                    completion_objects: 8,
                    completion_bytes: 512 * 1024,
                    retention_seconds: 9900,
                },
            }),
        };
        let mut directory = roster
            .encode_for_capacity(enrollment.capacity)
            .map_err(|_| Error::Invalid)?;
        directory.extend(
            authority
                .sign(&pndr_directory::signature_message(&directory).map_err(|_| Error::Invalid)?)
                .to_bytes(),
        );
        let proof = wire::AnchorProof {
            enrollment: enrollment.clone(),
            directory,
            epochs: vec![wire::EpochProof {
                transition: None,
                history: Vec::new(),
            }],
        };
        let old = check(wire::Arrangement::genesis(&enrollment))?;
        let intent = wire::MigrationIntent {
            enrollment: check(enrollment.identity())?,
            request: [123; 32],
            new: check(old.successor(&enrollment, [1, 2]))?,
            old,
            survivor: 1,
            target: 2,
            retention_until: 10000,
        };
        let maximum = wire::Counts {
            objects,
            bytes: 4096,
            records: 2000,
            metadata_bytes: 65536,
            completion_objects: 1,
            completion_bytes: 4096,
        };
        assert!(maximum.records > FINITE_IMPORT_RECORDS);
        let before = store.migration_spent()?;
        let result = store.migration_reserve(&credentials.maintenance, &intent, maximum, &proof);
        if success {
            let reserved = result?;
            // Local capacity admission cannot race an already funded import.
            assert!(matches!(
                store.grow_migration_bookkeeping(&enrollment, profile, S28_MAX_BOOKKEEPING_ROWS),
                Err(Error::Busy)
            ));
            let checked = check(wire::Record::parse(reserved.bytes(), &enrollment))?;
            assert_eq!(checked.fields().counts, maximum);
            assert_eq!(checked.fields().kind, wire::RESERVED);
            assert!(store.migration_spent()? > before);
            assert!(
                store
                    .migration_reserve(&credentials.maintenance, &intent, maximum, &proof)?
                    .bytes()
                    == reserved.bytes()
            );
        } else {
            assert!(matches!(result, Err(Error::Denied | Error::Busy)));
            assert!(
                store
                    .read(&mk(11, &check(intent.identity())?), 512)?
                    .is_none()
            );
            assert_eq!(store.migration_spent()?, before);
        }
        store.audit_inner()?;
    }
    Ok(())
}

#[test]
fn s30_local_bookkeeping_growth_is_quiescent_cas_and_durable() -> Result<()> {
    let mut suffix = [0; 8];
    getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
    let temp = Temp(std::env::temp_dir().join(format!(
        "pndr-migration-grow-{}-{}",
        std::process::id(),
        u64::from_be_bytes(suffix),
    )));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&temp.0)
        .map_err(|_| Error::StorageUnavailable)?;
    let profile = MigrationProfile::for_capacity(publication::wire::Capacity::S28LocalV1);
    let root = temp.0.join("protected");
    let (store, credentials, _) = fixture(&root, profile, 0)?;
    let enrollment = store.migration_config()?.ok_or(Error::Invalid)?.enrollment;
    // This receipt fixture has a J12 lane but no P3 state yet. Install the
    // genuine original publication context so the local admission can check
    // its native pending guard, as it does for the real selected source.
    let arrangement = check(wire::Arrangement::genesis(&enrollment))?;
    store.enroll_publication(&check(arrangement.pair(&enrollment))?, 0, ZERO)?;
    assert_eq!(
        store
            .migration_bookkeeping_profile(&enrollment)?
            .metadata_records,
        4096
    );
    // The projection component uses two genuinely materialized ciphertexts;
    // descriptor totals are an input to this accounting helper, not a native
    // history or a claim that a migration has taken place.
    let initial = wire::Counts {
        objects: 2,
        bytes: 128,
        records: 40,
        metadata_bytes: 4096,
        ..wire::Counts::default()
    };
    store.audit_inner()?;
    let unprotected = store.migration_freeze_bound(initial)?;
    assert_eq!(
        unprotected.records,
        initial.records + 4 + 3 * initial.objects
    );
    assert!(matches!(
        store.grow_migration_bookkeeping(&enrollment, profile, S28_MAX_BOOKKEEPING_ROWS),
        Err(Error::Busy)
    ));
    store.migration_protect([152; 32], 10000, true)?;
    store.audit_inner()?;
    let protected = store.migration_freeze_bound(initial)?;
    assert_eq!(protected.records, initial.records + 4);
    assert_eq!(protected.metadata_bytes, initial.metadata_bytes + 1219);
    let capture = |store: &Store| -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut rows = BTreeMap::new();
        let mut it = store.db.raw_iterator();
        it.seek_to_first();
        while it.valid() {
            rows.insert(
                it.key().ok_or(Error::IntegrityFailure)?.to_vec(),
                it.value().ok_or(Error::IntegrityFailure)?.to_vec(),
            );
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        Ok(rows)
    };
    let before = capture(&store)?;
    for records in [profile.metadata_records, profile.metadata_records - 1, 8193] {
        assert!(matches!(
            store.grow_migration_bookkeeping(&enrollment, profile, records),
            Err(Error::Invalid)
        ));
    }
    let mut other_enrollment = enrollment.clone();
    other_enrollment.retention_until -= 1;
    assert!(matches!(
        store.grow_migration_bookkeeping(&other_enrollment, profile, 8192),
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.migration_bookkeeping_profile(&other_enrollment),
        Err(Error::Denied)
    ));
    assert!(matches!(
        store.grow_migration_bookkeeping(
            &enrollment,
            MigrationProfile {
                metadata_bytes: profile.metadata_bytes - 1,
                ..profile
            },
            8192,
        ),
        Err(Error::ImmutableConflict)
    ));
    assert!(capture(&store)? == before);
    store.grow_migration_bookkeeping(&enrollment, profile, 8192)?;
    let mut expected = before.clone();
    let config = expected.get_mut(CONFIG).ok_or(Error::Invalid)?;
    let at = 9 + 4 + check(enrollment.encode())?.len() + 1 + 8;
    config[at..at + 8].copy_from_slice(&8192u64.to_be_bytes());
    assert!(capture(&store)? == expected);
    assert_eq!(
        store
            .migration_bookkeeping_profile(&enrollment)?
            .metadata_records,
        8192
    );
    assert!(store.authorize13(&credentials.maintenance, true).is_ok());
    assert!(matches!(
        store.grow_migration_bookkeeping(&enrollment, profile, 8192),
        Err(Error::ImmutableConflict)
    ));
    // The enlarged local capacity does not enlarge a wire inventory count.
    let mut excessive_inventory = initial;
    excessive_inventory.records = wire::MAX_RECORDS as u64 + 1;
    assert!(
        excessive_inventory
            .validate_for_capacity(enrollment.capacity)
            .is_err()
    );
    let envelope = RowEnvelope {
        mode: 2,
        finished: false,
        base: 5000,
        growth: 100,
    };
    assert!(RowEnvelope::parse(&envelope.encode(), 4096).is_err());
    assert!(RowEnvelope::parse(&envelope.encode(), 8192).is_ok());
    drop(store);
    let reopened = Store::open_with_clock(&root, Arc::new(Metrics::default()), Arc::new(Clock))?;
    reopened.audit_inner()?;
    assert_eq!(
        reopened
            .migration_bookkeeping_profile(&enrollment)?
            .metadata_records,
        8192
    );
    assert!(capture(&reopened)? == expected);
    drop(reopened);

    let (pending, _, _) = fixture(&temp.0.join("pending"), profile, 2)?;
    let original = pending
        .migration_config()?
        .ok_or(Error::Invalid)?
        .enrollment;
    let permission = pending
        .fc()?
        .permissions
        .iter()
        .find(|p| p.fields().right == 1)
        .ok_or(Error::Invalid)?
        .clone();
    pending.handle10(
        &a::Header10 {
            op: 1,
            permission,
            request: [153; 32],
            length: 76,
        },
        &a::reserve_body([154; 32], 64, [155; 32], 140),
    )?;
    assert!(matches!(
        pending.grow_migration_bookkeeping(&original, profile, 8192),
        Err(Error::Busy)
    ));
    assert_eq!(
        pending
            .migration_config()?
            .ok_or(Error::Invalid)?
            .profile
            .metadata_records,
        4096
    );
    pending.audit_inner()?;
    Ok(())
}

#[test]
fn s30_maintenance_reply_survives_work_but_not_incomplete_ingress() -> Result<()> {
    use crate::{Node, Stage};
    use std::{
        io::{Read, Write},
        net::Shutdown,
        os::unix::net::UnixStream,
        sync::atomic::{AtomicBool, AtomicUsize},
        thread,
        time::Duration,
    };
    struct Listener(Arc<AtomicBool>, Option<thread::JoinHandle<Result<()>>>);
    impl Drop for Listener {
        fn drop(&mut self) {
            self.0.store(true, Ordering::SeqCst);
            if let Some(worker) = self.1.take() {
                let _ = worker.join();
            }
        }
    }
    let mut suffix = [0; 8];
    getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
    let temp = Temp(std::env::temp_dir().join(format!(
        "pndr-s28-reply-{}-{}",
        std::process::id(),
        u64::from_be_bytes(suffix),
    )));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&temp.0)
        .map_err(|_| Error::StorageUnavailable)?;
    for current in [false, true] {
        let root = temp.0.join(if current { "current" } else { "ordinary" });
        let (store, credentials, receipts) = fixture(
            &root,
            MigrationProfile::for_capacity(publication::wire::Capacity::S28LocalV1),
            0,
        )?;
        drop(store);
        let mut node = Node::open_with_clock(&root, Arc::new(Metrics::default()), Arc::new(Clock))?;
        let calls = Arc::new(AtomicUsize::new(0));
        let observed_calls = calls.clone();
        node.set_hook(Arc::new(move |stage| {
            if stage == Stage::BeforeWork {
                observed_calls.fetch_add(1, Ordering::SeqCst);
                thread::sleep(Duration::from_millis(2100));
            }
            Ok(())
        }));
        let retained = node.test_store();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = stop.clone();
        let mut listener = Listener(
            stop,
            Some(thread::spawn(move || {
                if current {
                    node.serve_current_s28_batches(flag)
                } else {
                    node.serve(flag)
                }
            })),
        );
        let mut body = 2u16.to_be_bytes().to_vec();
        for receipt in &receipts[..2] {
            blob(&mut body, receipt)?;
        }
        let client = crate::migration_client::Client {
            endpoint: root.join("m.sock"),
            capability: credentials.maintenance.clone(),
        };
        let query = [151; 32];
        let result = client.call_with_query(RETAIN_ASSOCIATIONS, query, &body);
        if current {
            assert!(result?.is_empty());
        } else {
            assert!(matches!(result, Err(Error::PersistenceUncertain)));
        }
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        // Both listeners performed the same genuine authenticated durable work.
        // The ordinary listener still drops its reply when its old budget ends.
        retained.audit_inner()?;
        for receipt in &receipts[..2] {
            assert_eq!(
                retained.required(&mk(35, &wire::digest(receipt)), 318)?,
                *receipt
            );
        }
        let request = request(RETAIN_ASSOCIATIONS, &credentials.maintenance, query, &body)?;
        for slow in [false, true] {
            let mut stream =
                UnixStream::connect(&client.endpoint).map_err(|_| Error::StorageUnavailable)?;
            stream
                .set_read_timeout(Some(Duration::from_secs(4)))
                .map_err(|_| Error::StorageUnavailable)?;
            stream
                .write_all(&request[..request.len() - 1])
                .map_err(|_| Error::StorageUnavailable)?;
            if slow {
                thread::sleep(Duration::from_millis(2200));
            } else {
                stream
                    .shutdown(Shutdown::Write)
                    .map_err(|_| Error::StorageUnavailable)?;
            }
            let mut raw = Vec::new();
            stream
                .read_to_end(&mut raw)
                .map_err(|_| Error::StorageUnavailable)?;
            assert!(matches!(
                response_body(&raw, RETAIN_ASSOCIATIONS, &query),
                Err(Error::Invalid)
            ));
            assert_eq!(calls.load(Ordering::SeqCst), 1);
        }
        listener.0.store(true, Ordering::SeqCst);
        listener
            .1
            .take()
            .ok_or(Error::Invalid)?
            .join()
            .map_err(|_| Error::StorageUnavailable)??;
    }
    Ok(())
}

#[test]
fn s30_directory_refresh_preserves_activation_and_only_advances_signed_floor() -> Result<()> {
    use ed25519_dalek::{Signer, SigningKey};
    struct LaterClock;
    impl a::Clock for LaterClock {
        fn seconds(&self) -> Result<u64> {
            Ok(200)
        }
    }
    let mut suffix = [0; 8];
    getrandom::fill(&mut suffix).map_err(|_| Error::StorageUnavailable)?;
    let temp = Temp(std::env::temp_dir().join(format!(
        "pndr-directory-refresh-{}-{}",
        std::process::id(),
        u64::from_be_bytes(suffix),
    )));
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&temp.0)
        .map_err(|_| Error::StorageUnavailable)?;
    let root = temp.0.join("namespace");
    let (store, credentials, _) = fixture(
        &root,
        MigrationProfile::for_capacity(publication::wire::Capacity::S28LocalV1),
        0,
    )?;
    let enrollment = store.migration_config()?.ok_or(Error::Invalid)?.enrollment;
    let authority = SigningKey::from_bytes(&[21; 32]);
    let roster = pndr_directory::Roster {
        network: enrollment.network,
        directory_key: enrollment.directory_key,
        generation: 1,
        not_before: 50,
        expires_at: 150,
        services: std::array::from_fn(|slot| pndr_directory::Descriptor {
            slot: slot as u8,
            service: enrollment.domains[slot].service,
            public_key: enrollment.domains[slot].key,
            protocol: pndr_directory::MAILBOX_PROTOCOL,
            suite: pndr_directory::ED25519_SHA256_SUITE,
            operator: "local".into(),
            failure_domain: format!("logical-{slot}"),
            endpoint: format!("bootstrap-{slot}"),
            limits: pndr_directory::Limits {
                objects: 256,
                bytes: 128 * 1024 * 1024 + 512 * 1024,
                object_bytes: 8 * 1024 * 1024,
                catalog_records: FINITE_IMPORT_RECORDS,
                control_records: FINITE_IMPORT_RECORDS,
                migration_records: FINITE_IMPORT_RECORDS,
                completion_objects: 8,
                completion_bytes: 512 * 1024,
                retention_seconds: 9900,
            },
        }),
    };
    let sign = |roster: &pndr_directory::Roster, key: &SigningKey| -> Result<Vec<u8>> {
        let mut raw = roster
            .encode_for_capacity(enrollment.capacity)
            .map_err(|_| Error::Invalid)?;
        raw.extend(
            key.sign(&pndr_directory::signature_message(&raw).map_err(|_| Error::Invalid)?)
                .to_bytes(),
        );
        Ok(raw)
    };
    let original = sign(&roster, &authority)?;
    let proof = wire::AnchorProof {
        enrollment: enrollment.clone(),
        directory: original.clone(),
        epochs: vec![wire::EpochProof {
            history: Vec::new(),
            transition: None,
        }],
    };
    let arrangement = check(wire::Arrangement::genesis(&enrollment))?;
    let id = check(arrangement.identity())?;
    store.enroll_publication(&check(arrangement.pair(&enrollment))?, 0, ZERO)?;
    store.migration_protect([157; 32], enrollment.retention_until, true)?;
    store.migration_activate(&credentials.maintenance, &proof)?;
    let activation = store.required(&mk(32, &id), wire::MAX_PROOF_BYTES + 12)?;
    drop(store);
    let open = || Store::open_with_clock(&root, Arc::new(Metrics::default()), Arc::new(LaterClock));
    let store = open()?;
    store.audit_inner()?; // Expired original directory is still authenticated history.
    assert!(store.migration_discover(&credentials.discovery).is_err());
    let capture = |store: &Store| -> Result<BTreeMap<Vec<u8>, Vec<u8>>> {
        let mut rows = BTreeMap::new();
        let mut it = store.db.raw_iterator();
        it.seek_to_first();
        while it.valid() {
            rows.insert(
                it.key().ok_or(Error::IntegrityFailure)?.to_vec(),
                it.value().ok_or(Error::IntegrityFailure)?.to_vec(),
            );
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        Ok(rows)
    };
    let before = capture(&store)?;
    let mut renewed = roster.clone();
    renewed.generation = 2;
    renewed.not_before = 200;
    renewed.expires_at = 300;
    let fresh = sign(&renewed, &authority)?;
    let mut changed = renewed.clone();
    changed.services[0].limits.objects += 1;
    let mut fork = renewed.clone();
    fork.generation = 1;
    let mut expired = renewed.clone();
    expired.not_before = 60;
    expired.expires_at = 90;
    let other = SigningKey::from_bytes(&[99; 32]);
    let mut wrong_issuer = renewed.clone();
    wrong_issuer.directory_key = other.verifying_key().to_bytes();
    for refused in [
        sign(&changed, &authority)?,
        sign(&fork, &authority)?,
        sign(&expired, &authority)?,
        sign(&wrong_issuer, &other)?,
    ] {
        assert!(
            store
                .advance_migration_directory(&enrollment, &original, &refused)
                .is_err()
        );
        assert!(capture(&store)? == before);
    }
    store.advance_migration_directory(&enrollment, &original, &fresh)?;
    let mut expected = before;
    expected.insert(mk(31, &ZERO), fresh.clone());
    assert!(capture(&store)? == expected);
    store.advance_migration_directory(&enrollment, &original, &fresh)?;
    assert!(capture(&store)? == expected);
    assert_eq!(
        store.required(&mk(32, &id), wire::MAX_PROOF_BYTES + 12)?,
        activation
    );
    let mut same_generation_fork = renewed.clone();
    same_generation_fork.not_before -= 1;
    for refused in [original.clone(), sign(&same_generation_fork, &authority)?] {
        assert!(
            store
                .advance_migration_directory(&enrollment, &original, &refused)
                .is_err()
        );
        assert!(capture(&store)? == expected);
    }
    drop(store);
    let reopened = open()?;
    reopened.audit_inner()?;
    assert!(capture(&reopened)? == expected);
    reopened.migration_publication_context_for(id)?;
    assert_eq!(
        reopened.required(&mk(32, &id), wire::MAX_PROOF_BYTES + 12)?,
        activation
    );
    let discovery = reopened.migration_discover(&credentials.discovery)?;
    let mut r = Reader::new(&discovery);
    r.blob(16384)?;
    let current = check(wire::AnchorProof::parse(r.blob(wire::MAX_PROOF_BYTES)?))?;
    assert_eq!(current.directory, fresh);
    assert!(current.epochs == proof.epochs);
    let mut trust = pndr_directory::DirectoryTrust::from_retained(
        enrollment.network,
        enrollment.directory_key,
        &original,
    )
    .map_err(|_| Error::Invalid)?;
    assert!(proof.verify(&enrollment, &mut trust, 200).is_err());
    check(current.verify(&enrollment, &mut trust, 200))?;
    Ok(())
}
