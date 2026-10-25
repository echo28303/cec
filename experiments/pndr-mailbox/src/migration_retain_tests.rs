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

fn fixture(root: &Path) -> Result<(Store, MigrationCredentials, Vec<Vec<u8>>)> {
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
            max_object: 65536,
            max_bytes: 1024 * 1024,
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
            objects: 4096,
            bytes: 4 * 1024 * 1024 * 1024,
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
            let pin = if slot == 0 {
                store.pin()
            } else {
                peers[slot - 1].pin.clone()
            };
            publication::wire::Domain {
                service: *pin.service(),
                key: *pin.public_key(),
                enrollment: if slot == 0 {
                    enrolled.identity(&metrics)
                } else {
                    [31 + slot as u8; 32]
                },
            }
        }),
        namespaces: [namespace, [22; 32], [23; 32], [24; 32]],
        initial_slots: [0, 1],
        retention_until: 1000,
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
    let credentials = store.enroll_migration(
        &enrollment,
        0,
        MigrationProfile {
            metadata_bytes: 65536,
            metadata_records: 64,
        },
    )?;
    let reserve = funded
        .permissions
        .iter()
        .find(|p| p.fields().right == 1)
        .ok_or(Error::Invalid)?;
    let mut receipts = Vec::new();
    for index in 0..3u8 {
        let payload = vec![51 + index; 64];
        if index < 2 {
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
            peers[0]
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
    let (store, credentials, receipts) = fixture(&root)?;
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
