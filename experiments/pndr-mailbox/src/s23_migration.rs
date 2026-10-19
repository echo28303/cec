//! One explicit NONFINANCIAL common migration-client transport positive. Fresh
//! S13-profile data remains under W/migration; the selected provider listens at
//! the otherwise empty future84 backend alias only while this fixture is alive.
//! Synthetic native fields below are codec DATA, never native execution evidence.
use crate::{
    Error, Metrics, Node, Result, laboratory as l, migration as m, migration_client::Client,
    private_gateway as g, store::Store,
};
use ed25519_dalek::{Signer, SigningKey};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
pub const TAG: &[u8] = b"PNDRS23M\x01";
fn path(out: &mut Vec<u8>, value: &Path) -> Result<()> {
    l::blob(out, value.to_str().ok_or(Error::Invalid)?.as_bytes())
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::StorageUnavailable)
}
fn root(path: &Path) -> Result<()> {
    l::need(l::is_s23_path(path) && path.file_name().is_some_and(|n| n == "migration"))?;
    crate::private_root(path).map(|_| ())
}
fn provision(r: &mut l::Cursor<'_>, work: &Path) -> Result<()> {
    root(work)?;
    l::need(
        fs::read_dir(work)
            .map_err(|_| Error::StorageUnavailable)?
            .next()
            .is_none(),
    )?;
    let backend = r.path()?;
    let socks = r.path()?;
    let onion = std::str::from_utf8(r.blob(62)?)
        .map_err(|_| Error::Invalid)?
        .to_owned();
    r.end()?;
    l::need(
        backend.file_name().is_some_and(|n| n == "m.sock")
            && backend
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "rb"),
    )?;
    g::routes::validate_onion(&onion).map_err(|_| Error::Denied)?;
    let clock = work.join("clock");
    l::write(&clock, &101u64.to_be_bytes())?;
    let mut original = [0; 160];
    for block in original.chunks_exact_mut(32) {
        block.copy_from_slice(&l::random()?);
    }
    let network = original[..32].try_into().map_err(|_| Error::Invalid)?;
    let session = l::random()?;
    let mut domains = Vec::new();
    for name in ["a", "b", "c", "d"] {
        domains.push(l::provision_s23_migration_domain(
            &work.join(name),
            network,
            session,
            &clock,
        )?);
    }
    let seed = Zeroizing::new(l::random()?);
    let authority = SigningKey::from_bytes(&seed);
    let enrollment = m::wire::Enrollment {
        capacity: crate::publication::wire::Capacity::Legacy,
        original,
        network,
        directory_key: authority.verifying_key().to_bytes(),
        domains: std::array::from_fn(|slot| crate::publication::wire::Domain {
            service: *domains[slot].enrollment.pin.service(),
            key: *domains[slot].enrollment.pin.public_key(),
            enrollment: domains[slot].enrollment.identity(&Metrics::default()),
        }),
        namespaces: std::array::from_fn(|slot| *domains[slot].catalog.namespace()),
        initial_slots: [0, 1],
        retention_until: 1000,
        // No archive exists or is claimed: only AUDIT runs; these satisfy the
        // unchanged finite enrollment codec in an explicitly nonfinancial fixture.
        initial_native: crate::publication::wire::NativeBinding {
            parent: [0; 32],
            head: l::random()?,
            private_manifest: l::random()?,
            public_record: l::random()?,
            command: l::random()?,
            command_kind: 1,
            archive_digest: l::random()?,
            archive_length: 1,
        },
        initial_writer_generation: 1,
        initial_session: session,
    };
    let mut credentials = Vec::new();
    for (slot, domain) in domains.iter().enumerate() {
        let store = Store::open_with_clock(
            &domain.root,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.clone())),
        )?;
        credentials.push(store.enroll_migration(
            &enrollment,
            slot as u8,
            m::MigrationProfile {
                metadata_bytes: 65536,
                metadata_records: 64,
            },
        )?);
    }
    let raw_enrollment = enrollment.encode().map_err(|_| Error::Invalid)?;
    l::write(&work.join("enrollment"), &raw_enrollment)?;
    l::write(
        &work.join("audit-capability"),
        credentials[3].discovery.bytes(),
    )?;
    let context = crate::protocol::hash(
        b"CEC-PNDR-S23-NONFINANCIAL-MIGRATION-v1\0",
        &Metrics::default(),
    );
    let binding = g::routes::Binding::new(
        network,
        context,
        enrollment.identity().map_err(|_| Error::Invalid)?,
        authority.verifying_key().to_bytes(),
    )
    .map_err(|_| Error::Denied)?;
    let route = g::routes::Route::new(
        g::routes::RouteRole::Provider,
        enrollment.domains[3].key,
        "migration-fixture".to_owned(),
        onion,
        84,
        vec![g::operation_id(g::FAMILY_MIGRATION, m::AUDIT).ok_or(Error::Invalid)?],
    )
    .map_err(|_| Error::Denied)?;
    let start = now()?;
    let manifest = g::routes::Manifest::new(
        binding.clone(),
        1,
        [0; 32],
        start,
        start + 3600,
        vec![route],
    )
    .map_err(|_| Error::Denied)?;
    let mut signed = manifest.encode().map_err(|_| Error::Invalid)?;
    signed.extend(
        authority
            .sign(&g::routes::signature_message(&signed).map_err(|_| Error::Invalid)?)
            .to_bytes(),
    );
    let gateway_dir = work.join("g0");
    fs::create_dir(&gateway_dir).map_err(|_| Error::StorageUnavailable)?;
    fs::set_permissions(&gateway_dir, fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::StorageUnavailable)?;
    let config = g::Config {
        policy: g::routes::Policy::PrivateTorV1,
        binding,
        expected_manifest_digest: g::routes::signed_digest(&signed).map_err(|_| Error::Invalid)?,
        manifest: signed,
        service_key: enrollment.domains[3].key,
        alias: "migration-fixture".to_owned(),
        socks_socket: socks,
        listen_socket: gateway_dir.join("m.sock"),
        capacity: crate::publication::wire::Capacity::Legacy,
        handshake_timeout: Duration::from_secs(90),
        request_timeout: Duration::from_secs(90),
        service_timeout: Duration::from_secs(1800),
        max_connections: 16,
    };
    l::write(
        &work.join("gateway.config"),
        &config.encode().map_err(|_| Error::Denied)?,
    )?;
    let mut serve = TAG.to_vec();
    serve.push(2);
    path(&mut serve, work)?;
    path(&mut serve, &backend)?;
    serve.extend(1800000u32.to_be_bytes());
    l::write(&work.join("serve.plan"), &serve)?;
    let mut client = TAG.to_vec();
    client.push(3);
    path(&mut client, work)?;
    l::write(&work.join("client.plan"), &client)?;
    l::write(
        &work.join("fixture-ready"),
        b"S23_NONFINANCIAL_MIGRATION_ENROLLED\n",
    )
}
fn serve(r: &mut l::Cursor<'_>, work: &Path, stop: &'static AtomicBool) -> Result<()> {
    root(work)?;
    let backend = r.path()?;
    let millis = u32::from_be_bytes(r.array()?);
    r.end()?;
    l::need(
        (1..=3600000).contains(&millis)
            && backend.file_name().is_some_and(|n| n == "m.sock")
            && backend
                .parent()
                .and_then(Path::file_name)
                .is_some_and(|n| n == "rb"),
    )?;
    let flag = Arc::new(AtomicBool::new(false));
    let node = Node::open_with_clock_at_socket(
        &work.join("d"),
        &backend,
        Arc::new(Metrics::default()),
        Arc::new(l::LogicalClock(work.join("clock"))),
    )?;
    let monitor_flag = Arc::clone(&flag);
    let deadline = Instant::now() + Duration::from_millis(u64::from(millis));
    let monitor = std::thread::spawn(move || {
        while !stop.load(Ordering::SeqCst)
            && !monitor_flag.load(Ordering::SeqCst)
            && Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(20));
        }
        monitor_flag.store(true, Ordering::SeqCst);
    });
    let result = node.serve(Arc::clone(&flag));
    flag.store(true, Ordering::SeqCst);
    monitor.join().map_err(|_| Error::StorageUnavailable)?;
    result
}
fn client(r: &mut l::Cursor<'_>, work: &Path) -> Result<()> {
    r.end()?;
    root(work)?;
    let enrollment = m::wire::Enrollment::parse(&l::read(
        &work.join("enrollment"),
        m::wire::MAX_ENROLLMENT_BYTES,
    )?)
    .map_err(|_| Error::Denied)?;
    let config = g::Config::load(&work.join("gateway.config")).map_err(|_| Error::Denied)?;
    let expected = enrollment.identity().map_err(|_| Error::Invalid)?;
    l::need(
        config.binding.enrollment == expected
            && config.binding.network == enrollment.network
            && config.binding.directory_key == enrollment.directory_key
            && config.service_key == enrollment.domains[3].key
            && config.alias == "migration-fixture"
            && !enrollment.initial_slots.contains(&3),
    )?;
    let pin =
        crate::protocol::Pin::new(enrollment.network, config.service_key, &Metrics::default())?;
    let capability =
        m::Capability13::parse(&l::read(&work.join("audit-capability"), m::CAP_LEN)?, &pin)?;
    l::need(
        capability.enrollment() == expected
            && capability.namespace() == enrollment.namespaces[3]
            && capability.right() == m::DISCOVERY,
    )?;
    l::write(
        &work.join("client-started"),
        b"S23_NONFINANCIAL_AUDIT_DISPATCH_ONCE\n",
    )?;
    let response = Client {
        endpoint: config.listen_socket,
        capability,
    }
    .call(m::AUDIT, &[])?;
    // Retain actual received bytes before parsing or applying this fixture's
    // oracle. An oracle failure must not discard a successfully returned body.
    l::write(&work.join("audit-response"), &response)?;
    let audit = m::Audit13::parse(&response)?;
    verify_inactive_audit(&audit)?;
    l::write(
        &work.join("client-passed"),
        b"S23_NONFINANCIAL_MIGRATION_CLIENT_AUDIT_PASS\n",
    )
}
fn verify_inactive_audit(audit: &m::Audit13) -> Result<()> {
    // AUDIT reports the Store's ACTIVE arrangement, not its enrollment ID.
    // This independently enrolled standby has never activated or allocated:
    // only CONFIG+SPENT migration rows and the empty funded ledger exist.
    l::need(
        audit.arrangement == [0; 32]
            && audit.migration_spent == 0
            && audit.hold_objects == 0
            && audit.hold_bytes == 0
            && audit.objects == 0
            && audit.bytes == 0
            && audit.metadata_records == 2
            && (1..=65536).contains(&audit.metadata_bytes)
            && audit.funded[..15].iter().all(|count| *count == 0)
            && audit.funded[15] == 1,
    )
}
pub fn run(raw: &[u8], stop: &'static AtomicBool) -> Result<()> {
    let mut r = l::Cursor::new(raw);
    r.tag(TAG)?;
    let role = r.byte()?;
    let work = r.path()?;
    match role {
        1 => provision(&mut r, &work),
        2 => serve(&mut r, &work, stop),
        3 => client(&mut r, &work),
        _ => Err(Error::Denied),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{admission as a, catalog as c, journal as j, protocol as p, store::Limits};
    use std::os::unix::fs::DirBuilderExt;

    struct Clock;
    impl a::Clock for Clock {
        fn seconds(&self) -> Result<u64> {
            Ok(101)
        }
    }
    struct Scratch(std::path::PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            // Only this unique test-owned temporary tree, after its Store drops.
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    #[test]
    fn fresh_inactive_store_audit_reports_no_active_arrangement() -> Result<()> {
        let suffix: String = l::random()?[..12]
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let parent = fs::canonicalize(std::env::temp_dir())
            .map_err(|_| Error::StorageUnavailable)?
            .join(format!("pndr-s23-inactive-audit-{suffix}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&parent)
            .map_err(|_| Error::StorageUnavailable)?;
        let scratch = Scratch(parent);
        let network = l::random()?;
        let namespace = l::random()?;
        let stage = l::random()?;
        let policy = a::Policy::laboratory(l::random()?, l::random()?);
        let grants = [1, 2]
            .into_iter()
            .map(|right| p::Grant {
                capacity: p::Capacity::Legacy,
                namespace,
                id: if right == 1 { stage } else { [7; 32] },
                right,
                max_object: 1024,
                max_bytes: 8192,
                max_objects: 8,
                generation: 1,
            })
            .collect();
        let mut permissions = Vec::new();
        for right in [1, 2, 3] {
            permissions.push(a::PermissionFields {
                namespace,
                grant: if right == 1 { stage } else { l::random()? },
                account: policy.account,
                policy: policy.id,
                stage,
                set_request: if right == 3 { l::random()? } else { [0; 32] },
                generation: 1,
                right,
            });
        }
        let metrics = Arc::new(Metrics::default());
        let root = scratch.0.join("standby");
        let (_, journal, _) = Store::provision_journal(
            &root,
            network,
            namespace,
            Limits {
                objects: 256,
                bytes: 4194304,
            },
            grants,
            policy.clone(),
            permissions,
            c::DiscoverFields::new(namespace, l::random()?, l::random()?, 1, 2)?,
            c::reserved_metadata(&policy)?,
            j::LaneFields {
                lane: l::random()?,
                config: l::random()?,
                writer_generation: 1,
                writer_session: l::random()?,
                writer_grant: l::random()?,
                read_grant: l::random()?,
                recovery_grant: l::random()?,
            },
            Arc::clone(&metrics),
        )?;
        let mut domains = Vec::new();
        for slot in 0..4 {
            // Other services are enrollment codec DATA; only standby3 is needed
            // for this actual Store dispatch, with its genuine signed capability.
            let key = if slot == 3 {
                *journal.pin.public_key()
            } else {
                SigningKey::from_bytes(&l::random()?)
                    .verifying_key()
                    .to_bytes()
            };
            let pin = p::Pin::new(network, key, &metrics)?;
            domains.push(crate::publication::wire::Domain {
                service: *pin.service(),
                key,
                enrollment: if slot == 3 {
                    journal.identity(&metrics)
                } else {
                    l::random()?
                },
            });
        }
        let mut original = [1; 160];
        original[..32].copy_from_slice(&network);
        let enrollment = m::wire::Enrollment {
            capacity: crate::publication::wire::Capacity::Legacy,
            original,
            network,
            directory_key: SigningKey::from_bytes(&l::random()?)
                .verifying_key()
                .to_bytes(),
            domains: domains.try_into().map_err(|_| Error::Invalid)?,
            namespaces: [[1; 32], [2; 32], [3; 32], namespace],
            initial_slots: [0, 1],
            retention_until: 1000,
            initial_native: crate::publication::wire::NativeBinding {
                parent: [0; 32],
                head: l::random()?,
                private_manifest: l::random()?,
                public_record: l::random()?,
                command: l::random()?,
                command_kind: 1,
                archive_digest: l::random()?,
                archive_length: 1,
            },
            initial_writer_generation: 1,
            initial_session: l::random()?,
        };
        let store = Store::open_with_clock(&root, Arc::clone(&metrics), Arc::new(Clock))?;
        let credentials = store.enroll_migration(
            &enrollment,
            3,
            m::MigrationProfile {
                metadata_bytes: 65536,
                metadata_records: 64,
            },
        )?;
        let request = m::request(m::AUDIT, &credentials.discovery, l::random()?, &[])?;
        let header = m::Header13::parse(request.len() - 4, &request[4..], &journal.pin)?;
        let body = store.handle13(&header, &[])?;
        let audit = m::Audit13::parse(&body)?;
        assert_eq!(audit.arrangement, [0; 32]);
        assert_ne!(
            audit.arrangement,
            enrollment.identity().map_err(|_| Error::Invalid)?
        );
        verify_inactive_audit(&audit)?;
        let mut wrong = audit.clone();
        wrong.arrangement = enrollment.identity().map_err(|_| Error::Invalid)?;
        assert_eq!(verify_inactive_audit(&wrong), Err(Error::Invalid));
        wrong = audit;
        wrong.objects = 1;
        assert_eq!(verify_inactive_audit(&wrong), Err(Error::Invalid));
        Ok(())
    }
}
