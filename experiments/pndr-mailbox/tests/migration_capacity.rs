//! Ordinary provider quota components. Real independently provisioned local
//! Stores and signed directory records; no services, native execution or payment.
use ed25519_dalek::{Signer, SigningKey};
use pndr_mailbox::{
    Error, Metrics, Result, admission, catalog, journal, laboratory,
    migration::{self as m, pndr_directory as d, wire as w},
    migration_client as mc,
    protocol::{self as p, Id},
    publication::{self as v, wire as publication},
    store::{Limits, Store},
};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};
fn random() -> Result<Id> {
    laboratory::random()
}
fn wire<T>(value: w::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Invalid)
}
struct Clock(AtomicU64);
impl admission::Clock for Clock {
    fn seconds(&self) -> Result<u64> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}
struct Fixture {
    stores: Vec<Option<Store>>,
    credentials: Vec<m::MigrationCredentials>,
    enrollment: w::Enrollment,
    proof: w::AnchorProof,
    roots: Vec<PathBuf>,
    clock: Arc<Clock>,
    metrics: Arc<Metrics>,
    permissions: Vec<Vec<admission::Permission>>,
    owners: Vec<journal::Credentials>,
    journals: Vec<journal::Enrollment>,
    reads: Vec<p::Capability>,
}
struct LocalDomain {
    root: PathBuf,
    enrollment: journal::Enrollment,
    permissions: Vec<admission::Permission>,
    owner: journal::Credentials,
    read: p::Capability,
}
fn custom_domain(
    root: &std::path::Path,
    network: Id,
    session: Id,
    prepaid: u64,
    duplicate: bool,
) -> Result<LocalDomain> {
    let namespace = random()?;
    let stages = [random()?, random()?, random()?];
    let mut grants = Vec::new();
    for stage in stages {
        grants.push(p::Grant {
            namespace,
            id: stage,
            right: 1,
            max_object: 65536,
            max_bytes: 1048576,
            max_objects: 64,
            generation: 1,
        });
    }
    grants.push(p::Grant {
        namespace,
        id: random()?,
        right: 2,
        max_object: 65536,
        max_bytes: 1048576,
        max_objects: 64,
        generation: 1,
    });
    let mut policy = admission::Policy::laboratory(random()?, random()?);
    policy.prepaid = prepaid;
    policy.stage_bytes = 524288;
    policy.lifetime_reservations = 128;
    policy.protected_sets = 32;
    policy.protected_members = 240;
    policy.protected_bytes = 3145728;
    policy.completion_records = 64;
    policy.completion_objects = 8;
    policy.completion_bytes = 524288;
    let mut permissions = Vec::new();
    for stage in stages {
        for right in [1, 2] {
            permissions.push(admission::PermissionFields {
                namespace,
                grant: if right == 1 { stage } else { random()? },
                account: policy.account,
                policy: policy.id,
                stage,
                set_request: [0; 32],
                generation: 1,
                right,
            });
        }
    }
    permissions.push(admission::PermissionFields {
        namespace,
        grant: random()?,
        account: policy.account,
        policy: policy.id,
        stage: stages[2],
        set_request: random()?,
        generation: 1,
        right: 3,
    });
    if duplicate {
        permissions.push(admission::PermissionFields {
            namespace,
            grant: random()?,
            account: policy.account,
            policy: policy.id,
            stage: stages[0],
            set_request: [0; 32],
            generation: 1,
            right: 2,
        });
    }
    let discover = catalog::DiscoverFields::new(namespace, random()?, random()?, 1, 2)?;
    let lane = journal::LaneFields {
        lane: random()?,
        config: random()?,
        writer_generation: 1,
        writer_session: session,
        writer_grant: random()?,
        read_grant: random()?,
        recovery_grant: random()?,
    };
    let (funded, enrollment, owner) = Store::provision_journal(
        root,
        network,
        namespace,
        Limits {
            objects: 256,
            bytes: 4194304,
        },
        grants,
        policy.clone(),
        permissions,
        discover,
        catalog::reserved_metadata(&policy)?,
        lane,
        Arc::new(Metrics::default()),
    )?;
    Ok(LocalDomain {
        root: root.to_owned(),
        enrollment,
        permissions: funded.permissions,
        owner,
        read: funded
            .legacy
            .capabilities
            .into_iter()
            .find(|cap| cap.grant().right == 2)
            .ok_or(Error::Invalid)?,
    })
}
impl Fixture {
    fn new(label: &str, target_profiles: [m::MigrationProfile; 2]) -> Result<Self> {
        Self::with_funds(label, target_profiles, false)
    }
    fn with_funds(
        label: &str,
        target_profiles: [m::MigrationProfile; 2],
        low_funds: bool,
    ) -> Result<Self> {
        Self::with_profiles(
            label,
            [
                full_profile(),
                full_profile(),
                target_profiles[0],
                target_profiles[1],
            ],
            if low_funds { Some((1, false)) } else { None },
        )
    }
    fn with_profiles(
        label: &str,
        profiles: [m::MigrationProfile; 4],
        custom: Option<(u64, bool)>,
    ) -> Result<Self> {
        let parent = PathBuf::from(
            std::env::var_os("PNDR_S13_PRIVATE_DIR")
                .or_else(|| std::env::var_os("PNDR_S12H_PRIVATE_DIR"))
                .ok_or(Error::Invalid)?,
        );
        laboratory::inside(&parent)?;
        if !parent.starts_with(laboratory::PRIVATE_S13) {
            return Err(Error::Denied);
        }
        let nonce = random()?;
        let suffix: String = nonce[..8].iter().map(|b| format!("{b:02x}")).collect();
        let root = parent.join(format!("capacity-{label}-{suffix}"));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        let clock_path = root.join("clock");
        let mut clock_file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&clock_path)
            .map_err(|_| Error::StorageUnavailable)?;
        clock_file
            .write_all(b"100\n")
            .map_err(|_| Error::StorageUnavailable)?;
        clock_file
            .sync_all()
            .map_err(|_| Error::StorageUnavailable)?;
        let network = random()?;
        let session = random()?;
        let mut originals = Vec::new();
        for slot in 0..4 {
            let path = root.join(format!("service-{slot}"));
            originals.push(
                if let Some((funding, duplicate)) = custom.filter(|_| slot == 3) {
                    custom_domain(&path, network, session, funding, duplicate)?
                } else {
                    let value =
                        laboratory::provision_s13_domain(&path, network, session, &clock_path)?;
                    LocalDomain {
                        root: value.root,
                        enrollment: value.enrollment,
                        permissions: value.permissions,
                        owner: value.credentials,
                        read: value.catalog.read().clone(),
                    }
                },
            );
        }
        let metrics = Arc::new(Metrics::default());
        let clock = Arc::new(Clock(AtomicU64::new(100)));
        let authority = SigningKey::from_bytes(&random()?);
        let mut original = [0; 160];
        original[..32].copy_from_slice(&network);
        for id in original[32..].chunks_exact_mut(32) {
            id.copy_from_slice(&random()?);
        }
        let enrollment = w::Enrollment {
            original,
            network,
            directory_key: authority.verifying_key().to_bytes(),
            domains: std::array::from_fn(|slot| publication::Domain {
                service: *originals[slot].enrollment.pin.service(),
                key: *originals[slot].enrollment.pin.public_key(),
                enrollment: originals[slot].enrollment.identity(&metrics),
            }),
            namespaces: std::array::from_fn(|slot| originals[slot].enrollment.namespace),
            initial_slots: [0, 1],
            retention_until: 900,
            // An opaque component enrollment binding, never a native proof.
            initial_native: publication::NativeBinding {
                parent: random()?,
                head: random()?,
                private_manifest: random()?,
                public_record: random()?,
                command: random()?,
                command_kind: 1,
                archive_digest: random()?,
                archive_length: 1,
            },
            initial_writer_generation: 1,
            initial_session: session,
        };
        let roster = d::Roster {
            network,
            directory_key: enrollment.directory_key,
            generation: 1,
            not_before: 99,
            expires_at: 1000,
            services: std::array::from_fn(|slot| d::Descriptor {
                slot: slot as u8,
                service: enrollment.domains[slot].service,
                public_key: enrollment.domains[slot].key,
                protocol: 1,
                suite: 1,
                operator: format!("operator-{slot}"),
                failure_domain: format!("domain-{slot}"),
                endpoint: format!("service-{slot}"),
                limits: d::Limits {
                    objects: 256,
                    bytes: 4194304,
                    object_bytes: 65536,
                    catalog_records: 4096,
                    control_records: 4096,
                    migration_records: 4096,
                    completion_objects: 8,
                    completion_bytes: 524288,
                    retention_seconds: 1000,
                },
            }),
        };
        let mut signed = roster.encode().map_err(|_| Error::Invalid)?;
        let message = d::signature_message(&signed).map_err(|_| Error::Invalid)?;
        signed.extend(authority.sign(&message).to_bytes());
        let proof = w::AnchorProof {
            enrollment: enrollment.clone(),
            directory: signed,
            epochs: vec![w::EpochProof {
                history: Vec::new(),
                transition: None,
            }],
        };
        let roots: Vec<_> = originals.iter().map(|o| o.root.clone()).collect();
        let mut stores = Vec::new();
        let mut credentials = Vec::new();
        for (slot, path) in roots.iter().enumerate() {
            let store = Store::open_with_clock(path, metrics.clone(), clock.clone())?;
            let profile = profiles[slot];
            credentials.push(store.enroll_migration(&enrollment, slot as u8, profile)?);
            stores.push(Some(store));
        }
        let owners = originals.iter().map(|o| o.owner.clone()).collect();
        let journals = originals.iter().map(|o| o.enrollment.clone()).collect();
        let reads = originals.iter().map(|o| o.read.clone()).collect();
        let permissions = originals.into_iter().map(|o| o.permissions).collect();
        Ok(Self {
            permissions,
            owners,
            journals,
            stores,
            credentials,
            enrollment,
            proof,
            roots,
            clock,
            metrics,
            reads,
        })
    }
    fn store(&self, slot: usize) -> &Store {
        self.stores[slot].as_ref().expect("owned open store")
    }
    fn intent(&self, target: u8) -> Result<w::MigrationIntent> {
        let old = wire(w::Arrangement::genesis(&self.enrollment))?;
        Ok(w::MigrationIntent {
            enrollment: wire(self.enrollment.identity())?,
            request: random()?,
            new: wire(old.successor(&self.enrollment, [1, target]))?,
            old,
            survivor: 1,
            target,
            retention_until: 300,
        })
    }
    fn reserve(
        &self,
        slot: usize,
        intent: &w::MigrationIntent,
        counts: w::Counts,
    ) -> Result<w::Record> {
        self.store(slot).migration_reserve(
            &self.credentials[slot].maintenance,
            intent,
            counts,
            &self.proof,
        )
    }
    fn accounting(&self, slot: usize) -> Result<m::Audit13> {
        self.store(slot)
            .migration_accounting(&self.credentials[slot].discovery)
    }
    fn reopen(&mut self, slot: usize) -> Result<()> {
        drop(self.stores[slot].take());
        self.stores[slot] = Some(Store::open_with_clock(
            &self.roots[slot],
            self.metrics.clone(),
            self.clock.clone(),
        )?);
        Ok(())
    }
}
fn full_profile() -> m::MigrationProfile {
    m::MigrationProfile {
        metadata_bytes: m::FINITE_METADATA_BYTES as u64,
        metadata_records: 4096,
    }
}
fn minimum() -> w::Counts {
    w::Counts {
        objects: 1,
        bytes: 1,
        records: 1,
        metadata_bytes: 1024,
        completion_objects: 0,
        completion_bytes: 0,
    }
}
fn unchanged_promise(before: &m::Audit13, after: &m::Audit13) {
    assert_eq!(after.migration_spent, before.migration_spent);
    assert_eq!(
        (after.hold_objects, after.hold_bytes),
        (before.hold_objects, before.hold_bytes)
    );
    assert_eq!(after.funded, before.funded);
}
fn dispatch13(
    f: &Fixture,
    slot: usize,
    operation: u8,
    query: Id,
    body: &[u8],
    maintenance: bool,
) -> Result<Vec<u8>> {
    let credentials = &f.credentials[slot];
    let cap = if maintenance {
        &credentials.maintenance
    } else {
        &credentials.discovery
    };
    let frame = m::request(operation, cap, query, body)?;
    let header = m::Header13::parse(
        frame.len() - 4,
        &frame[4..4 + m::HEADER],
        &f.store(slot).pin(),
    )?;
    f.store(slot).handle13(&header, &frame[4 + m::HEADER..])
}
fn authenticated_audit(f: &Fixture, slot: usize) -> Result<m::Audit13> {
    m::Audit13::parse(&dispatch13(f, slot, m::AUDIT, random()?, &[], false)?)
}
fn authenticated_reserve(
    f: &Fixture,
    slot: usize,
    intent: &w::MigrationIntent,
    maximum: w::Counts,
) -> Result<w::Record> {
    let mut body = Vec::new();
    laboratory::blob(&mut body, &wire(intent.encode())?)?;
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
    laboratory::blob(&mut body, &wire(f.proof.encode())?)?;
    wire(w::Record::parse(
        &dispatch13(
            f,
            slot,
            m::RESERVE_IMPORT,
            wire(intent.identity())?,
            &body,
            true,
        )?,
        &f.enrollment,
    ))
}
fn authenticated_freeze(
    f: &Fixture,
    intent: &w::MigrationIntent,
    reserved: &w::Record,
) -> Result<m::FrozenPackage> {
    let mut body = Vec::new();
    laboratory::blob(&mut body, &wire(intent.encode())?)?;
    laboratory::blob(&mut body, reserved.bytes())?;
    laboratory::blob(&mut body, &wire(f.proof.encode())?)?;
    m::FrozenPackage::parse(
        &dispatch13(
            f,
            intent.survivor as usize,
            m::FREEZE,
            wire(intent.identity())?,
            &body,
            true,
        )?,
        &f.enrollment,
    )
}

#[test]
fn native_quiescent_preflight_and_freeze_preserve_unfinished_tickets() -> Result<()> {
    for expired in [false, true] {
        let f = Fixture::new("quiescent-tickets", [full_profile(); 2])?;
        let arrangement = wire(w::Arrangement::genesis(&f.enrollment))?;
        let arrangement_id = wire(arrangement.identity())?;
        for slot in [0, 1] {
            f.store(slot)
                .migration_activate(&f.credentials[slot].maintenance, &f.proof)?;
        }
        let initial = authenticated_audit(&f, 1)?;
        mc::native_quiescent_preflight(&initial, arrangement_id)?;
        assert!(matches!(
            mc::native_quiescent_preflight(&initial, random()?),
            Err(Error::Denied)
        ));
        let target_before = authenticated_audit(&f, 2)?;
        let permission = f.permissions[1]
            .iter()
            .find(|cap| cap.fields().right == 1)
            .ok_or(Error::Invalid)?;
        let dispatch = |op, request, body: &[u8]| -> Result<Vec<u8>> {
            let frame = admission::request(op, permission, request, body)?;
            let mut body = arrangement_id.to_vec();
            laboratory::blob(&mut body, &frame)?;
            dispatch13(&f, 1, m::ADMISSION, request, &body, false)
        };
        let request = random()?;
        let object = random()?;
        let bytes = b"quiescent-audit-race";
        let body =
            admission::reserve_body(object, bytes.len() as u32, p::hash(bytes, &f.metrics), 140);
        let ticket = dispatch(1, request, &body)?;
        let pending = authenticated_audit(&f, 1)?;
        assert_eq!(
            (pending.funded[1], pending.funded[2]),
            (1, bytes.len() as u64)
        );
        assert!(matches!(
            mc::native_quiescent_preflight(&pending, arrangement_id),
            Err(Error::Busy)
        ));
        assert_eq!(authenticated_audit(&f, 2)?, target_before);
        if expired {
            f.clock.0.store(141, Ordering::SeqCst);
            assert_eq!(dispatch(6, request, &ticket)?, ticket);
            let audit = authenticated_audit(&f, 1)?;
            assert_eq!(
                (audit.funded[1], audit.funded[2], audit.funded[12]),
                (0, 0, 1)
            );
            assert_ne!(audit.funded[0], audit.funded[10]);
            assert!(matches!(
                mc::native_quiescent_preflight(&audit, arrangement_id),
                Err(Error::Busy)
            ));
            assert_eq!(authenticated_audit(&f, 2)?, target_before);
        }
        // The earlier empty AUDIT cannot authorize a cut after this new ticket.
        let intent = f.intent(2)?;
        let reserved = authenticated_reserve(&f, 2, &intent, m::native_quiescent_import_maximum())?;
        let accepted = authenticated_audit(&f, 2)?;
        let source_before = authenticated_audit(&f, 1)?;
        assert!(matches!(
            authenticated_freeze(&f, &intent, &reserved),
            Err(Error::Busy)
        ));
        assert_eq!(authenticated_audit(&f, 1)?, source_before);
        assert_eq!(authenticated_audit(&f, 2)?, accepted);
        // A new reservation still succeeds: the failed cut did not write DRAIN.
        let next_request = random()?;
        let next_object = random()?;
        // The unchanged fixture policy allows at most forty seconds from the
        // current clock, including the branch that explicitly expired a ticket.
        let next_expiry = f
            .clock
            .0
            .load(Ordering::SeqCst)
            .checked_add(40)
            .ok_or(Error::Invalid)?;
        let next_body =
            admission::reserve_body(next_object, 1, p::hash(&[91], &f.metrics), next_expiry);
        let mut next = dispatch(1, next_request, &next_body)?;
        next.push(91);
        let raw = dispatch(2, next_request, &next)?;
        let receipt = p::Receipt::verify(
            &raw,
            &f.store(1).pin(),
            &f.enrollment.namespaces[1],
            &next_object,
            &f.metrics,
        )?;
        receipt.verify_bytes(&[91], &f.metrics)?;
        let mut completion = ticket.clone();
        completion.extend(bytes);
        if expired {
            assert!(matches!(
                dispatch(2, request, &completion),
                Err(Error::Busy)
            ));
            assert!(matches!(
                authenticated_freeze(&f, &intent, &reserved),
                Err(Error::Busy)
            ));
            assert_eq!(authenticated_audit(&f, 2)?, accepted);
        } else {
            let raw = dispatch(2, request, &completion)?;
            let receipt = p::Receipt::verify(
                &raw,
                &f.store(1).pin(),
                &f.enrollment.namespaces[1],
                &object,
                &f.metrics,
            )?;
            receipt.verify_bytes(bytes, &f.metrics)?;
            mc::native_quiescent_preflight(&authenticated_audit(&f, 1)?, arrangement_id)?;
            authenticated_freeze(&f, &intent, &reserved)?;
        }
        f.store(1).audit()?;
        f.store(2).audit()?;
    }
    Ok(())
}

#[test]
fn native_quiescent_grant_packing_exact_bound_refuses_before_debit() -> Result<()> {
    let mut f = Fixture::new("quiescent-packing", [full_profile(); 2])?;
    let maximum = w::Counts {
        bytes: 3_014_658,
        ..m::native_quiescent_import_maximum()
    };
    let intent = f.intent(2)?;
    let reserved = authenticated_reserve(&f, 2, &intent, maximum)?;
    let accepted = authenticated_audit(&f, 2)?;
    assert_eq!(
        (accepted.hold_objects, accepted.hold_bytes),
        (64, 3_014_658)
    );
    assert_eq!(
        authenticated_reserve(&f, 2, &intent, maximum)?.bytes(),
        reserved.bytes()
    );
    assert_eq!(authenticated_audit(&f, 2)?, accepted);
    f.reopen(2)?;
    assert_eq!(
        authenticated_reserve(&f, 2, &intent, maximum)?.bytes(),
        reserved.bytes()
    );
    assert_eq!(authenticated_audit(&f, 2)?, accepted);
    let before = authenticated_audit(&f, 3)?;
    let refused_intent = f.intent(3)?;
    let oversized = w::Counts {
        bytes: 3_014_659,
        ..maximum
    };
    assert!(matches!(
        authenticated_reserve(&f, 3, &refused_intent, oversized),
        Err(Error::Busy)
    ));
    // Authenticating the supplied Anchor retains its signed directory floor
    // before service-capacity preflight. Permit exactly that one metadata row:
    // mk(31, ZERO) is 35 bytes and its value is the exact signed roster. All
    // other accounting, including debit, holds and payload, must be unchanged.
    let mut expected = before.clone();
    expected.metadata_records += 1;
    expected.metadata_bytes += 35 + f.proof.directory.len() as u64;
    assert_eq!(authenticated_audit(&f, 3)?, expected);
    // Repeating the refusal cannot retain any additional row or change debit.
    assert!(matches!(
        authenticated_reserve(&f, 3, &refused_intent, oversized),
        Err(Error::Busy)
    ));
    assert_eq!(authenticated_audit(&f, 3)?, expected);
    Ok(())
}

#[test]
fn native_quiescent_large_payload_migrates_with_original_limits() -> Result<()> {
    let f = Fixture::new("quiescent-payload", [full_profile(); 2])?;
    let maximum = m::native_quiescent_import_maximum();
    let now = f.clock.0.load(Ordering::SeqCst);
    let mut trust = d::DirectoryTrust::new(f.enrollment.network, f.enrollment.directory_key)
        .map_err(|_| Error::Invalid)?;
    let directory = trust
        .verify(&f.proof.directory, now)
        .map_err(|_| Error::Invalid)?;
    assert_eq!(directory.network(), &f.enrollment.network);
    assert_eq!(directory.directory_key(), &f.enrollment.directory_key);
    let requirements = mc::native_quiescent_requirements(
        f.enrollment
            .retention_until
            .checked_sub(now)
            .ok_or(Error::Invalid)?,
    );
    let survivor = &f.enrollment.domains[1].service;
    let target = &f.enrollment.domains[2].service;
    directory
        .qualifying_pair(survivor, target, now, &requirements)
        .map_err(|_| Error::Invalid)?;
    // Directory declarations retain positive completion capability requirements
    // even though the accepted quiescent reservation carries no future work.
    assert_eq!(
        (maximum.completion_objects, maximum.completion_bytes),
        (0, 0)
    );
    for zero_objects in [true, false] {
        let mut invalid = requirements.clone();
        if zero_objects {
            invalid.completion_objects = 0;
        } else {
            invalid.completion_bytes = 0;
        }
        assert!(matches!(
            directory.qualifying_pair(survivor, target, now, &invalid),
            Err(d::Error::Capacity)
        ));
    }
    let mut retained = Vec::new();
    for index in 0..46 {
        let bytes = vec![index as u8 + 1; 65536];
        let receipt = materialize_grant(&f, 1, &bytes, None, index / 16)?;
        retained.push((receipt, bytes));
        if index % 8 == 7 || index == 45 {
            let start = index / 8 * 8;
            let batch: Vec<_> = retained[start..]
                .iter()
                .map(|(receipt, _)| receipt.clone())
                .collect();
            protect(&f, 1, &batch, 300)?;
        }
    }
    for slot in [0, 1] {
        f.store(slot)
            .migration_activate(&f.credentials[slot].maintenance, &f.proof)?;
    }
    let arrangement = wire(w::Arrangement::genesis(&f.enrollment))?;
    let source = authenticated_audit(&f, 1)?;
    assert_eq!((source.objects, source.bytes), (46, 3_014_656));
    assert!(source.bytes > 2_490_370 && source.bytes <= maximum.bytes);
    mc::native_quiescent_preflight(&source, wire(arrangement.identity())?)?;
    let proof = replace_component(&f, &f.proof, 1, 2, maximum)?;
    let transition = proof.epochs[0].transition.as_ref().ok_or(Error::Invalid)?;
    let target = authenticated_audit(&f, 2)?;
    assert_eq!((target.objects, target.bytes), (46, 3_014_656));
    for (original, bytes) in retained {
        let (receipt, actual) = f.store(2).get(&f.reads[2], original.fields().object)?;
        assert_eq!(actual, bytes);
        receipt.verify_bytes(&actual, &f.metrics)?;
        assert_eq!(receipt.fields().object, original.fields().object);
        assert_eq!(receipt.fields().namespace, f.enrollment.namespaces[2]);
    }
    assert_eq!(authenticated_audit(&f, 2)?, target);
    assert_eq!(wire(transition.intent.new.identity())?, target.arrangement);
    f.store(1).audit()?;
    f.store(2).audit()?;
    Ok(())
}
#[test]
fn reservation_control_profile_exact_bound_and_one_byte_below() -> Result<()> {
    let mut short = full_profile();
    short.metadata_bytes -= 1;
    let f = Fixture::new("metadata", [full_profile(), short])?;
    let maximum = w::Counts {
        metadata_bytes: m::MAX_METADATA as u64,
        ..minimum()
    };
    let accepted = f.intent(2)?;
    let record = f.reserve(2, &accepted, maximum)?;
    assert_eq!(record.fields().counts, maximum);
    let charged = f.accounting(2)?;
    assert!(charged.migration_spent > 0);
    assert_eq!((charged.hold_objects, charged.hold_bytes), (1, 1));
    assert_eq!(f.reserve(2, &accepted, maximum)?.bytes(), record.bytes());
    unchanged_promise(&charged, &f.accounting(2)?);
    let before = f.accounting(3)?;
    assert!(matches!(
        f.reserve(3, &f.intent(3)?, maximum),
        Err(Error::Busy)
    ));
    unchanged_promise(&before, &f.accounting(3)?);
    // Even a small inventory cannot activate a one-byte-short complete-control
    // profile: the full future proof/package allowance must exist before debit.
    assert!(matches!(
        f.reserve(3, &f.intent(3)?, minimum()),
        Err(Error::Busy)
    ));
    unchanged_promise(&before, &f.accounting(3)?);
    f.store(2).audit()?;
    f.store(3).audit()?;
    Ok(())
}
#[test]
fn future_phase_rows_complete_two_migrations_at_bound_and_refuse_one_below() -> Result<()> {
    let maximum = w::Counts {
        objects: 0,
        bytes: 0,
        records: 128,
        metadata_bytes: m::MAX_METADATA as u64,
        completion_objects: 0,
        completion_bytes: 0,
    };
    // Fresh target rows are enrollment config, spent, authenticated directory.
    // The assertion is actual lifecycle completion, not just this calculation.
    let at = 3 + 2 * (maximum.records + m::ROW_PHASE_CONTROL);
    let f = Fixture::new(
        "phase-rows",
        [
            m::MigrationProfile {
                metadata_records: at,
                ..full_profile()
            },
            m::MigrationProfile {
                metadata_records: at - 1,
                ..full_profile()
            },
        ],
    )?;
    let before = f.accounting(3)?;
    assert!(matches!(
        f.reserve(3, &f.intent(3)?, maximum),
        Err(Error::Busy)
    ));
    unchanged_promise(&before, &f.accounting(3)?);
    drop(f);
    // Both actual replacements use targets with exact future phase headroom.
    let f = Fixture::new(
        "two-phases",
        [m::MigrationProfile {
            metadata_records: at,
            ..full_profile()
        }; 2],
    )?;
    for slot in [0, 1] {
        f.store(slot)
            .migration_activate(&f.credentials[slot].maintenance, &f.proof)?;
    }
    let first = replace_component(&f, &f.proof, 1, 2, maximum)?;
    let second = replace_component(&f, &first, 2, 3, maximum)?;
    assert_eq!(second.epochs.len(), 3);
    for slot in [1, 2, 3] {
        f.store(slot).audit()?;
    }
    Ok(())
}
fn replace_component(
    f: &Fixture,
    old_proof: &w::AnchorProof,
    survivor: u8,
    target: u8,
    maximum: w::Counts,
) -> Result<w::AnchorProof> {
    let mut trust = d::DirectoryTrust::new(f.enrollment.network, f.enrollment.directory_key)
        .map_err(|_| Error::Invalid)?;
    let old = wire(old_proof.verify(&f.enrollment, &mut trust, 100))?;
    let arrangement = match old_proof
        .epochs
        .iter()
        .rev()
        .find_map(|epoch| epoch.transition.as_ref())
    {
        Some(transition) => transition.intent.new.clone(),
        None => wire(w::Arrangement::genesis(&f.enrollment))?,
    };
    assert_eq!(wire(arrangement.identity())?, old.arrangement_identity());
    let intent = w::MigrationIntent {
        enrollment: wire(f.enrollment.identity())?,
        request: random()?,
        new: wire(arrangement.successor(&f.enrollment, [survivor, target]))?,
        old: arrangement,
        survivor,
        target,
        retention_until: 300,
    };
    let source = f.store(survivor as usize);
    let destination = f.store(target as usize);
    let source_cap = &f.credentials[survivor as usize].maintenance;
    let target_cap = &f.credentials[target as usize].maintenance;
    let reserved = destination.migration_reserve(target_cap, &intent, maximum, old_proof)?;
    let package = source.migration_freeze(source_cap, &intent, &reserved, old_proof)?;
    destination.migration_begin_import(target_cap, &package)?;
    for index in 0..package.inventory.items.len() {
        let (item, raw) =
            source.migration_export(source_cap, wire(intent.identity())?, index as u64)?;
        if item.kind == w::OBJECT {
            destination.migration_import_object(
                target_cap,
                wire(intent.identity())?,
                item.key,
                &raw,
            )?;
        } else {
            destination.migration_import_metadata(
                target_cap,
                wire(intent.identity())?,
                item.kind,
                item.key,
                &raw,
            )?;
        }
    }
    let (ready, translation) = destination.migration_ready(target_cap, wire(intent.identity())?)?;
    let selected =
        source.migration_select(source_cap, wire(intent.identity())?, &ready, &translation)?;
    let selected_before = f.accounting(survivor as usize)?;
    assert_eq!(
        source
            .migration_select(source_cap, wire(intent.identity())?, &ready, &translation)?
            .bytes(),
        selected.bytes()
    );
    unchanged_promise(&selected_before, &f.accounting(survivor as usize)?);
    let ack = destination.migration_ack(target_cap, wire(intent.identity())?, &selected)?;
    let mut proof = old_proof.clone();
    proof.epochs.last_mut().ok_or(Error::Invalid)?.transition = Some(w::TransitionProof {
        intent,
        inventory: package.inventory,
        translation,
        records: [
            reserved.bytes().to_vec(),
            package.freeze.bytes().to_vec(),
            ready.bytes().to_vec(),
            selected.bytes().to_vec(),
            ack.bytes().to_vec(),
        ],
    });
    proof.epochs.push(w::EpochProof {
        history: Vec::new(),
        transition: None,
    });
    source.migration_activate(source_cap, &proof)?;
    destination.migration_activate(target_cap, &proof)?;
    // Exact replies remain available after the envelope closes.
    assert_eq!(
        destination
            .migration_ack(target_cap, wire(package.intent.identity())?, &selected)?
            .bytes(),
        ack.bytes()
    );
    Ok(proof)
}
#[test]
fn completion_and_payload_holds_survive_retry_reopen_and_expiry() -> Result<()> {
    let mut f = Fixture::new("holds", [full_profile(), full_profile()])?;
    let completion = m::finite_import_maximum();
    let first = f.intent(2)?;
    let record = f.reserve(2, &first, completion)?;
    let full = f.accounting(2)?;
    assert_eq!(
        (full.hold_objects, full.hold_bytes),
        (
            m::FINITE_IMPORT_OBJECTS + m::FINITE_COMPLETION_OBJECTS,
            m::FINITE_IMPORT_BYTES + m::FINITE_COMPLETION_BYTES
        )
    );
    assert!(matches!(
        f.reserve(
            2,
            &f.intent(2)?,
            w::Counts {
                objects: 256,
                bytes: 256,
                records: 512,
                ..minimum()
            }
        ),
        Err(Error::Busy)
    ));
    unchanged_promise(&full, &f.accounting(2)?);
    assert_eq!(f.reserve(2, &first, completion)?.bytes(), record.bytes());
    unchanged_promise(&full, &f.accounting(2)?);
    f.reopen(2)?;
    unchanged_promise(&full, &f.accounting(2)?);
    assert_eq!(f.reserve(2, &first, completion)?.bytes(), record.bytes());
    f.clock.0.store(301, Ordering::SeqCst);
    unchanged_promise(&full, &f.accounting(2)?);
    assert!(matches!(
        f.reserve(2, &f.intent(2)?, minimum()),
        Err(Error::Busy)
    ));
    unchanged_promise(&full, &f.accounting(2)?);
    f.store(2).audit()?;
    Ok(())
}

#[test]
fn completion_objects_below_at_and_above_directory_bound() -> Result<()> {
    let f = Fixture::new("completion-objects", [full_profile(); 2])?;
    for (slot, objects) in [(2, 7), (3, 8)] {
        let before = f.accounting(slot)?;
        let rejected = w::Counts {
            objects: 0,
            bytes: 0,
            completion_objects: 9,
            completion_bytes: 9,
            ..minimum()
        };
        assert!(matches!(
            f.reserve(slot, &f.intent(slot as u8)?, rejected),
            Err(Error::Busy)
        ));
        unchanged_promise(&before, &f.accounting(slot)?);
        let accepted = w::Counts {
            objects: 0,
            bytes: 0,
            completion_objects: objects,
            completion_bytes: objects,
            ..minimum()
        };
        f.reserve(slot, &f.intent(slot as u8)?, accepted)?;
        let after = f.accounting(slot)?;
        assert_eq!((after.hold_objects, after.hold_bytes), (objects, objects));
    }
    Ok(())
}
#[test]
fn completion_bytes_below_at_and_above_directory_bound() -> Result<()> {
    let f = Fixture::new("completion-bytes", [full_profile(); 2])?;
    for (slot, bytes) in [(2, 524287), (3, 524288)] {
        let before = f.accounting(slot)?;
        let rejected = w::Counts {
            objects: 0,
            bytes: 0,
            completion_objects: 8,
            completion_bytes: 524289,
            ..minimum()
        };
        assert!(matches!(
            f.reserve(slot, &f.intent(slot as u8)?, rejected),
            Err(Error::Busy)
        ));
        unchanged_promise(&before, &f.accounting(slot)?);
        let accepted = w::Counts {
            objects: 0,
            bytes: 0,
            completion_objects: 8,
            completion_bytes: bytes,
            ..minimum()
        };
        f.reserve(slot, &f.intent(slot as u8)?, accepted)?;
        let after = f.accounting(slot)?;
        assert_eq!((after.hold_objects, after.hold_bytes), (8, bytes));
    }
    Ok(())
}
#[test]
fn insufficient_sponsored_funds_refuse_before_debit_or_hold() -> Result<()> {
    let f = Fixture::with_funds("funds", [full_profile(); 2], true)?;
    let before = f.accounting(3)?;
    assert!(matches!(
        f.reserve(3, &f.intent(3)?, minimum()),
        Err(Error::Busy)
    ));
    unchanged_promise(&before, &f.accounting(3)?);
    f.store(3).audit()?;
    Ok(())
}
fn materialize(f: &Fixture, slot: usize, bytes: &[u8]) -> Result<p::Receipt> {
    materialize_scoped(f, slot, bytes, None)
}
fn materialize_scoped(
    f: &Fixture,
    slot: usize,
    bytes: &[u8],
    arrangement: Option<Id>,
) -> Result<p::Receipt> {
    materialize_grant(f, slot, bytes, arrangement, 0)
}
fn materialize_grant(
    f: &Fixture,
    slot: usize,
    bytes: &[u8],
    arrangement: Option<Id>,
    stage: usize,
) -> Result<p::Receipt> {
    let cap = f.permissions[slot]
        .iter()
        .filter(|p| p.fields().right == 1)
        .nth(stage)
        .ok_or(Error::Invalid)?;
    let id = random()?;
    let store = f.store(slot);
    let call = |op, body: &[u8]| -> Result<Vec<u8>> {
        let raw = admission::request(op, cap, id, body)?;
        if let Some(arrangement) = arrangement {
            let mut body = arrangement.to_vec();
            body.extend((raw.len() as u32).to_be_bytes());
            body.extend(raw.as_slice());
            let outer = m::request(m::ADMISSION, &f.credentials[slot].discovery, id, &body)?;
            let header =
                m::Header13::parse(outer.len() - 4, &outer[4..4 + m::HEADER], &store.pin())?;
            store.handle13(&header, &outer[4 + m::HEADER..])
        } else {
            let header = admission::Header10::parse(
                raw.len() - 4,
                &raw[4..4 + admission::HEADER],
                &store.pin(),
                &f.metrics,
            )?;
            store.handle10(&header, &raw[4 + admission::HEADER..])
        }
    };
    let ticket = call(
        1,
        &admission::reserve_body(id, bytes.len() as u32, p::hash(bytes, &f.metrics), 140),
    )?;
    let mut body = ticket;
    body.extend(bytes);
    p::Receipt::verify(
        &call(2, &body)?,
        &store.pin(),
        &f.enrollment.namespaces[slot],
        &id,
        &f.metrics,
    )
}
fn protect(f: &Fixture, slot: usize, receipts: &[p::Receipt], until: u64) -> Result<()> {
    let stage = receipts.first().ok_or(Error::Invalid)?.fields().put_grant;
    let cap = f.permissions[slot]
        .iter()
        .rev()
        .find(|p| p.fields().right == 2 && p.fields().stage == stage)
        .ok_or(Error::Invalid)?;
    let mut members: Vec<_> = receipts
        .iter()
        .map(admission::Association::from_receipt)
        .collect();
    members.sort_by_key(|member| member.object);
    let body = admission::protect_body(until, &members)?;
    let raw = admission::request(3, cap, random()?, &body)?;
    let header = admission::Header10::parse(
        raw.len() - 4,
        &raw[4..4 + admission::HEADER],
        &f.store(slot).pin(),
        &f.metrics,
    )?;
    f.store(slot)
        .handle10(&header, &raw[4 + admission::HEADER..])?;
    Ok(())
}
#[test]
fn actual_payload_occupancy_and_future_holds_have_independent_limits() -> Result<()> {
    let f = Fixture::new("actual-payload", [full_profile(); 2])?;
    materialize(&f, 2, &[17])?;
    materialize(&f, 3, &[19, 23])?;
    let before = f.accounting(2)?;
    assert_eq!((before.objects, before.bytes), (1, 1));
    let object_over = w::Counts {
        objects: 256,
        bytes: 256,
        records: 512,
        ..minimum()
    };
    assert!(matches!(
        f.reserve(2, &f.intent(2)?, object_over),
        Err(Error::Busy)
    ));
    unchanged_promise(&before, &f.accounting(2)?);
    let compatible = w::Counts {
        objects: m::FINITE_IMPORT_OBJECTS - 1,
        ..m::finite_import_maximum()
    };
    f.reserve(2, &f.intent(2)?, compatible)?;
    assert_eq!(
        f.accounting(2)?.hold_objects,
        compatible.objects + compatible.completion_objects
    );
    let before = f.accounting(3)?;
    assert_eq!((before.objects, before.bytes), (1, 2));
    let byte_over = w::Counts {
        objects: 1,
        bytes: 4194303,
        records: 512,
        ..minimum()
    };
    assert!(matches!(
        f.reserve(3, &f.intent(3)?, byte_over),
        Err(Error::Busy)
    ));
    unchanged_promise(&before, &f.accounting(3)?);
    f.reserve(3, &f.intent(3)?, compatible)?;
    assert_eq!(
        f.accounting(3)?.hold_bytes,
        compatible.bytes + compatible.completion_bytes
    );
    Ok(())
}

#[test]
fn low_source_and_retiring_profiles_refuse_before_barriers() -> Result<()> {
    for slot in [0, 1] {
        let mut profiles = [full_profile(); 4];
        profiles[slot].metadata_bytes -= 1;
        let f = Fixture::with_profiles("low-source-retiring", profiles, None)?;
        for member in [0, 1] {
            f.store(member)
                .migration_activate(&f.credentials[member].maintenance, &f.proof)?;
        }
        let intent = f.intent(2)?;
        let before = f.accounting(slot)?;
        if slot == 1 {
            let reserved = f.reserve(2, &intent, m::finite_import_maximum())?;
            assert!(matches!(
                f.store(1).migration_freeze(
                    &f.credentials[1].maintenance,
                    &intent,
                    &reserved,
                    &f.proof
                ),
                Err(Error::Busy)
            ));
        } else {
            assert!(matches!(
                f.store(0).migration_drain_departing(
                    &f.credentials[0].maintenance,
                    &intent,
                    &f.proof
                ),
                Err(Error::Busy)
            ));
        }
        unchanged_promise(&before, &f.accounting(slot)?);
        let arrangement = wire(w::Arrangement::genesis(&f.enrollment))?;
        // A real post-refusal admission proves neither DRAIN nor a live row
        // envelope was accepted. This is an ordinary owner-scoped payload.
        materialize_scoped(&f, slot, &[91], Some(wire(arrangement.identity())?))?;
    }
    Ok(())
}
#[test]
fn short_positive_protection_interval_refuses_before_obligation() -> Result<()> {
    let f = Fixture::new("short-term", [full_profile(); 2])?;
    let mut intent = f.intent(2)?;
    intent.retention_until = 119;
    let before = f.accounting(2)?;
    assert!(matches!(f.reserve(2, &intent, minimum()), Err(Error::Busy)));
    unchanged_promise(&before, &f.accounting(2)?);
    intent.request = random()?;
    intent.retention_until = 120;
    f.reserve(2, &intent, minimum())?;
    Ok(())
}
#[test]
fn source_short_existing_coverage_refuses_before_drain() -> Result<()> {
    let f = Fixture::new("source-coverage", [full_profile(); 2])?;
    let receipt = materialize(&f, 1, &[37])?;
    protect(&f, 1, &[receipt], 200)?;
    for member in [0, 1] {
        f.store(member)
            .migration_activate(&f.credentials[member].maintenance, &f.proof)?;
    }
    let intent = f.intent(2)?;
    let reserved = f.reserve(2, &intent, m::finite_import_maximum())?;
    let before = f.accounting(1)?;
    assert!(matches!(
        f.store(1)
            .migration_freeze(&f.credentials[1].maintenance, &intent, &reserved, &f.proof),
        Err(Error::Busy)
    ));
    unchanged_promise(&before, &f.accounting(1)?);
    let old = wire(w::Arrangement::genesis(&f.enrollment))?;
    materialize_scoped(&f, 1, &[39], Some(wire(old.identity())?))?;
    Ok(())
}
#[test]
fn mixed_grant_flush_and_enabled_cap_preserve_exact_maintenance_retries() -> Result<()> {
    let f = Fixture::with_profiles("mixed-grants", [full_profile(); 4], Some((200000000, true)))?;
    let disabled = f.permissions[3]
        .iter()
        .find(|p| p.fields().right == 2)
        .ok_or(Error::Invalid)?
        .fields()
        .grant;
    f.store(3).disable_grant(disabled)?;
    let mut receipts = Vec::new();
    for i in 0..16 {
        let mut bytes = vec![i; 65536];
        bytes[..32].copy_from_slice(&random()?);
        receipts.push(materialize(&f, 3, &bytes)?);
        if i == 7 {
            protect(&f, 3, &receipts[..8], 300)?;
        }
        if i == 8 {
            protect(&f, 3, &receipts[8..9], 300)?;
        }
    }
    let first_bytes = vec![111; 65536];
    let second_bytes = vec![113; 65536];
    let source_receipt = materialize(&f, 1, &first_bytes)?;
    materialize(&f, 1, &second_bytes)?;
    for member in [0, 1] {
        f.store(member)
            .migration_activate(&f.credentials[member].maintenance, &f.proof)?;
    }
    let maximum = w::Counts {
        objects: 2,
        bytes: 131072,
        records: 128,
        metadata_bytes: m::MAX_METADATA as u64,
        completion_objects: 0,
        completion_bytes: 0,
    };
    let proof = replace_component(&f, &f.proof, 1, 3, maximum)?;
    let transition = proof.epochs[0].transition.as_ref().ok_or(Error::Invalid)?;
    let id = wire(transition.intent.identity())?;
    let arrangement = wire(transition.intent.new.identity())?;
    // Stage zero is deliberately full (16 * 64KiB). Use the actual still
    // available next owner grant for this unrelated post-activation write.
    materialize_grant(&f, 3, &[117], Some(arrangement), 1)?;
    let before = f.accounting(3)?;
    let (ready, map) = f
        .store(3)
        .migration_ready(&f.credentials[3].maintenance, id)?;
    assert_eq!(ready.bytes(), transition.records[2]);
    assert_eq!(
        wire(map.identity())?,
        wire(transition.translation.identity())?
    );
    f.store(3).migration_import_object(
        &f.credentials[3].maintenance,
        id,
        source_receipt.fields().object,
        &first_bytes,
    )?;
    assert_eq!(f.accounting(3)?.encode(), before.encode());
    assert!(before.funded[5] >= 5); // actual multi-stage flush plus final coverage
    Ok(())
}

#[cfg(feature = "s12h-coordinator")]
#[test]
fn frozen_intent_and_drain_reopen_preserve_original_cut_bounds() -> Result<()> {
    use std::{
        io::{Read, Write},
        os::unix::net::UnixListener,
        thread,
        time::{Duration, Instant},
    };
    // Obtain the exact real final row extent from a complete fresh source cut.
    // The interrupted fixtures below must complete under that same tight bound.
    let baseline = Fixture::new("cut-bound", [full_profile(); 2])?;
    for slot in [0, 1] {
        baseline
            .store(slot)
            .migration_activate(&baseline.credentials[slot].maintenance, &baseline.proof)?;
    }
    let intent = baseline.intent(2)?;
    let mut maximum = minimum();
    maximum.records = 128;
    maximum.metadata_bytes = m::MAX_METADATA as u64;
    let reserved = baseline.reserve(2, &intent, maximum)?;
    let package = baseline.store(1).migration_freeze(
        &baseline.credentials[1].maintenance,
        &intent,
        &reserved,
        &baseline.proof,
    )?;
    maximum.records = wire(package.inventory.counts())?.records;
    assert!(maximum.records < 128);
    for (departing, stage) in [(false, 5), (false, 7), (true, 5), (true, 7)] {
        let mut f = Fixture::new("cut-resume", [full_profile(); 2])?;
        for slot in [0, 1] {
            f.store(slot)
                .migration_activate(&f.credentials[slot].maintenance, &f.proof)?;
        }
        let intent = f.intent(2)?;
        let id = wire(intent.identity())?;
        let reserved = f.reserve(2, &intent, maximum)?;
        let actor = if departing { 0 } else { 1 };
        let suffix: String = random()?[..8].iter().map(|b| format!("{b:02x}")).collect();
        let endpoint = PathBuf::from(laboratory::PRIVATE_S13).join(format!("p-{suffix}.sock"));
        let listener = UnixListener::bind(&endpoint).map_err(|_| Error::StorageUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        m::configure_migration_pause(f.roots[actor].clone(), endpoint, stage, id)?;
        let observer = thread::spawn(move || -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        thread::sleep(Duration::from_millis(10))
                    }
                    _ => return Err(Error::StorageUnavailable),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .map_err(|_| Error::StorageUnavailable)?;
            stream
                .set_write_timeout(Some(Duration::from_secs(5)))
                .map_err(|_| Error::StorageUnavailable)?;
            let mut event = [0; 46];
            stream
                .read_exact(&mut event)
                .map_err(|_| Error::StorageUnavailable)?;
            assert_eq!(&event[..13], b"PNDRS13PAUSE\x01");
            assert_eq!(event[13], stage);
            assert_eq!(&event[14..], &id);
            // Interrupt after the actual durable boundary, before signing/final
            // result persistence, then close and reopen the very same Store.
            stream
                .write_all(&[1])
                .map_err(|_| Error::StorageUnavailable)?;
            Ok(())
        });
        let interrupted = if departing {
            f.store(actor)
                .migration_drain_departing(&f.credentials[actor].maintenance, &intent, &f.proof)
                .map(|_| ())
        } else {
            f.store(actor)
                .migration_freeze(
                    &f.credentials[actor].maintenance,
                    &intent,
                    &reserved,
                    &f.proof,
                )
                .map(|_| ())
        };
        observer.join().map_err(|_| Error::StorageUnavailable)??;
        assert!(matches!(interrupted, Err(Error::Denied)));
        f.reopen(actor)?;
        if departing {
            let view = f.store(actor).migration_drain_departing(
                &f.credentials[actor].maintenance,
                &intent,
                &f.proof,
            )?;
            assert_eq!(
                view.encode()?,
                f.store(actor)
                    .migration_drain_departing(
                        &f.credentials[actor].maintenance,
                        &intent,
                        &f.proof
                    )?
                    .encode()?
            );
        } else {
            let package = f.store(actor).migration_freeze(
                &f.credentials[actor].maintenance,
                &intent,
                &reserved,
                &f.proof,
            )?;
            assert!(wire(package.inventory.counts())?.records <= maximum.records);
            assert_eq!(
                package.encode()?,
                f.store(actor)
                    .migration_freeze(
                        &f.credentials[actor].maintenance,
                        &intent,
                        &reserved,
                        &f.proof
                    )?
                    .encode()?
            );
        }
        f.store(actor).audit()?;
    }
    Ok(())
}

// Same genuine provider transaction sequence as publication.rs components;
// opaque fixture bytes and native bindings make no native/payment claim.
fn cursor_publication(
    f: &Fixture,
    slots: [usize; 2],
    arrangement: Option<Id>,
    pair: &publication::Pair,
    head: Id,
    generation: u64,
    session: Id,
    kind: u8,
) -> Result<v::Transaction> {
    let mut members = [[0; 140]; 2];
    let mut references = [[0; 64]; 2];
    let mut expected = [[0; 112]; 2];
    for (domain, slot) in slots.into_iter().enumerate() {
        let receipt = materialize_scoped(f, slot, b"cursor-regression", arrangement)?;
        let association = admission::Association::from_receipt(&receipt);
        let mut raw = Vec::new();
        association.encode(&mut raw);
        members[domain] = raw.try_into().map_err(|_| Error::Invalid)?;
        let protection = f.permissions[slot]
            .iter()
            .find(|cap| cap.fields().right == 2 && cap.fields().stage == association.grant)
            .ok_or(Error::Invalid)?;
        let request = random()?;
        let body = admission::protect_body(300, &[association])?;
        let frame = admission::request(3, protection, request, &body)?;
        if let Some(arrangement) = arrangement {
            let mut body = arrangement.to_vec();
            body.extend((frame.len() as u32).to_be_bytes());
            body.extend(frame.as_slice());
            let frame = m::request(m::ADMISSION, &f.credentials[slot].discovery, request, &body)?;
            let header = m::Header13::parse(
                frame.len() - 4,
                &frame[4..4 + m::HEADER],
                &f.store(slot).pin(),
            )?;
            f.store(slot).handle13(&header, &frame[4 + m::HEADER..])?;
        } else {
            let header = admission::Header10::parse(
                frame.len() - 4,
                &frame[4..4 + admission::HEADER],
                &f.store(slot).pin(),
                &f.metrics,
            )?;
            f.store(slot)
                .handle10(&header, &frame[4 + admission::HEADER..])?;
        }
        references[domain][..32].copy_from_slice(&protection.fields().grant);
        references[domain][32..].copy_from_slice(&request);
        if kind == publication::FENCE {
            // P3 journal state is separate from arrangement publication state.
            // Observe and authenticate its actual current cursor for each FENCE;
            // publication FENCEs must not silently mutate that original journal.
            let challenge = random()?;
            let frame = journal::request(journal::OBSERVE, &f.owners[slot].read, challenge, &[])?;
            let header = journal::Header12::parse(
                frame.len() - 4,
                &frame[4..4 + journal::HEADER],
                &f.store(slot).pin(),
                &f.metrics,
            )?;
            let raw = f.store(slot).handle12(&header, &[])?;
            let observation = journal::Observation::verify(
                &raw,
                &f.journals[slot],
                &challenge,
                None,
                &f.metrics,
            )?;
            let cursor = observation.expected();
            assert!(cursor == f.journals[slot].initial(&f.metrics));
            let mut raw = cursor.revision.to_be_bytes().to_vec();
            raw.extend(cursor.cut);
            raw.extend(cursor.selected);
            raw.extend(cursor.generation.to_be_bytes());
            raw.extend(cursor.session);
            expected[domain] = raw.try_into().map_err(|_| Error::Invalid)?;
        }
    }
    let statement = publication::Statement {
        pair: pair.identity().map_err(|_| Error::Invalid)?,
        request: random()?,
        kind,
        generation,
        session,
        native: publication::NativeBinding {
            parent: head,
            head: if kind == publication::FENCE {
                head
            } else {
                f.enrollment.initial_native.head
            },
            private_manifest: random()?,
            public_record: random()?,
            command: random()?,
            command_kind: 1,
            archive_digest: p::hash(b"cursor-regression", &f.metrics),
            archive_length: 17,
        },
        intents: members,
        closure: std::array::from_fn(|i| publication::Closure {
            root: members[i],
            members: vec![members[i]],
            sets: vec![references[i]],
        }),
        expected,
        next_session: if kind == publication::FENCE {
            random()?
        } else {
            [0; 32]
        },
        next_grants: if kind == publication::FENCE {
            [random()?, random()?]
        } else {
            [[0; 32]; 2]
        },
    };
    statement.encode().map_err(|_| Error::Invalid)?;
    let cap = |slot: usize| {
        if kind == publication::FENCE {
            &f.owners[slot].recovery
        } else {
            &f.owners[slot].writer
        }
    };
    let a = f
        .store(slots[0])
        .publication_prepare(cap(slots[0]), &statement, None)?;
    let b = f
        .store(slots[1])
        .publication_prepare(cap(slots[1]), &statement, Some(&a))?;
    let id = statement.identity().map_err(|_| Error::Invalid)?;
    let c = f
        .store(slots[0])
        .publication_decide(cap(slots[0]), id, Some(&b), true)?;
    let r =
        f.store(slots[1])
            .publication_resolve(&f.owners[slots[1]].recovery, &statement, &a, &c)?;
    let z = f
        .store(slots[0])
        .publication_settle(&f.owners[slots[0]].recovery, id, &r)?;
    publication::Committed::verify(
        pair,
        statement.clone(),
        [a.bytes(), b.bytes(), c.bytes(), r.bytes(), z.bytes()],
    )
    .map_err(|_| Error::Invalid)?;
    let transaction = v::Transaction {
        statement,
        records: vec![a, b, c, r, z],
    };
    f.store(slots[1])
        .publication_retain_terminal(&f.owners[slots[1]].recovery, &transaction)?;
    Ok(transaction)
}

#[test]
fn historical_observe_cursor_is_stale_only_for_exact_different_pair() -> Result<()> {
    let f = Fixture::new("cursor-history", [full_profile(); 2])?;
    let genesis = wire(w::Arrangement::genesis(&f.enrollment))?;
    let old_pair = wire(genesis.pair(&f.enrollment))?;
    let genesis_id = wire(genesis.identity())?;
    for slot in [0, 1] {
        f.store(slot)
            .enroll_publication(&old_pair, slot as u8, [0; 32])?;
    }
    // Genuine legacy signed cursor shares the S13 genesis Pair, but belongs
    // to another row scope. It must never turn a current-pair fork into Stale.
    let alias = cursor_publication(
        &f,
        [0, 1],
        None,
        &old_pair,
        [0; 32],
        1,
        f.enrollment.initial_session,
        publication::PUBLISH,
    )?;
    for slot in [0, 1] {
        f.store(slot)
            .migration_activate(&f.credentials[slot].maintenance, &f.proof)?;
    }
    let alias_floor = &alias.records[4];
    assert!(matches!(
        f.store(0).publication_observe(
            &f.owners[0].recovery,
            random()?,
            alias_floor.fields().revision,
            alias_floor.identity()
        ),
        Err(Error::ImmutableConflict)
    ));
    let old = cursor_publication(
        &f,
        [0, 1],
        Some(genesis_id),
        &old_pair,
        f.enrollment.initial_native.head,
        1,
        f.enrollment.initial_session,
        publication::FENCE,
    )?;
    let mut proof = f.proof.clone();
    proof.epochs[0].history.push(w::HistoryProof {
        statement: old.statement.encode().map_err(|_| Error::Invalid)?,
        records: old.records.iter().map(|r| r.bytes().to_vec()).collect(),
    });
    let successor = replace_component(&f, &proof, 0, 2, m::finite_import_maximum())?;
    let next = &successor.epochs[0]
        .transition
        .as_ref()
        .ok_or(Error::Invalid)?
        .intent
        .new;
    let pair = wire(next.pair(&f.enrollment))?;
    let cap = &f.owners[0].recovery;
    let old_floor = &old.records[4];
    let old_id = old.statement.identity().map_err(|_| Error::Invalid)?;
    let genesis_retained = f.store(0).publication_get(cap, old_id)?.encode()?;
    let genesis_accounting = f.accounting(0)?.encode();
    // The selected pair starts at revision zero. Its anchor remains DATA until
    // the owner FENCE; the exact genesis cursor receives a signed guarded view.
    let challenge = random()?;
    let pair_id = pair.identity().map_err(|_| Error::Invalid)?;
    let observed = f.store(0).publication_observe(cap, challenge, 0, pair_id)?;
    let snapshot = publication::Snapshot::verify(&observed.snapshot, &pair, challenge, 0)
        .map_err(|_| Error::Invalid)?;
    assert!(snapshot.fields().revision == 0 && snapshot.fields().cut == pair_id);
    assert!(!snapshot.fields().ready);
    assert!(old_floor.fields().revision > snapshot.fields().revision);
    let mut wrong_old = old_floor.identity();
    wrong_old[0] ^= 1;
    for (revision, cut) in [
        (old_floor.fields().revision, wrong_old),
        (old_floor.fields().revision + 1, old_floor.identity()),
        (old_floor.fields().revision + 100, random()?),
    ] {
        assert!(matches!(
            f.store(0)
                .publication_observe(cap, random()?, revision, cut),
            Err(Error::ImmutableConflict)
        ));
    }
    // An authenticated old tip above the new pair's revision is still stale,
    // while the independent unknown/wrong future cursors above stay conflicts.
    assert!(matches!(
        f.store(0).publication_observe(
            cap,
            random()?,
            old_floor.fields().revision,
            old_floor.identity()
        ),
        Err(Error::Stale)
    ));
    assert!(f.store(0).publication_get(cap, old_id)?.encode()? == genesis_retained);
    f.store(0).audit()?;
    assert!(f.accounting(0)?.encode() == genesis_accounting);
    let current = cursor_publication(
        &f,
        [0, 2],
        Some(wire(next.identity())?),
        &pair,
        f.enrollment.initial_native.head,
        2,
        old.statement.next_session,
        publication::FENCE,
    )?;
    let current_floor = &current.records[4];
    let retained = f.store(0).publication_get(cap, old_id)?.encode()?;
    let before = f.accounting(0)?.encode();
    f.store(0).audit()?;
    // The owner FENCE now establishes current readiness. Preserve the exact
    // current positive and malformed-cursor controls at this later revision.
    let challenge = random()?;
    let observed = f.store(0).publication_observe(
        cap,
        challenge,
        current_floor.fields().revision,
        current_floor.identity(),
    )?;
    let snapshot = publication::Snapshot::verify(&observed.snapshot, &pair, challenge, 0)
        .map_err(|_| Error::Invalid)?;
    assert!(snapshot.fields().ready);
    let mut wrong = current_floor.identity();
    wrong[0] ^= 1;
    for (revision, cut) in [
        (current_floor.fields().revision, wrong),
        (
            current_floor.fields().revision + 1,
            current_floor.identity(),
        ),
        (current_floor.fields().revision + 100, random()?),
        (0, wrong),
        (old_floor.fields().revision + 100, old_floor.identity()),
    ] {
        assert!(matches!(
            f.store(0)
                .publication_observe(cap, random()?, revision, cut),
            Err(Error::ImmutableConflict)
        ));
    }
    assert!(f.store(0).publication_get(cap, old_id)?.encode()? == retained);
    assert!(f.accounting(0)?.encode() == before);
    assert!(matches!(
        f.store(0).publication_observe(
            cap,
            random()?,
            old_floor.fields().revision,
            old_floor.identity()
        ),
        Err(Error::Stale)
    ));
    assert!(matches!(
        f.store(0).publication_observe(
            cap,
            random()?,
            0,
            old_pair.identity().map_err(|_| Error::Invalid)?
        ),
        Err(Error::Stale)
    ));
    assert!(f.store(0).publication_get(cap, old_id)?.encode()? == retained);
    f.store(0).audit()?;
    assert!(f.accounting(0)?.encode() == before);
    Ok(())
}

#[test]
fn drain_preserves_exact_reservation_and_completion_until_frozen_cut() -> Result<()> {
    // Exercise the real departing actor first, then the common-survivor cut.
    // Both dispatch through actual authenticated S13 ADMISSION frames and S10.
    for departing in [true, false] {
        let f = Fixture::new("drain-retries", [full_profile(); 2])?;
        let arrangement = wire(w::Arrangement::genesis(&f.enrollment))?;
        let arrangement_id = wire(arrangement.identity())?;
        for slot in [0, 1] {
            f.store(slot)
                .migration_activate(&f.credentials[slot].maintenance, &f.proof)?;
        }
        let actor = if departing { 0 } else { 1 };
        let store = f.store(actor);
        let permission = f.permissions[actor]
            .iter()
            .find(|cap| cap.fields().right == 1)
            .ok_or(Error::Invalid)?;
        let dispatch = |op, request, body: &[u8], wrapped| -> Result<Vec<u8>> {
            let frame = admission::request(op, permission, request, body)?;
            if wrapped {
                let mut body = arrangement_id.to_vec();
                body.extend((frame.len() as u32).to_be_bytes());
                body.extend(frame.as_slice());
                let frame = m::request(
                    m::ADMISSION,
                    &f.credentials[actor].discovery,
                    request,
                    &body,
                )?;
                let header =
                    m::Header13::parse(frame.len() - 4, &frame[4..4 + m::HEADER], &store.pin())?;
                store.handle13(&header, &frame[4 + m::HEADER..])
            } else {
                let header = admission::Header10::parse(
                    frame.len() - 4,
                    &frame[4..4 + admission::HEADER],
                    &store.pin(),
                    &f.metrics,
                )?;
                store.handle10(&header, &frame[4 + admission::HEADER..])
            }
        };
        let bytes = b"pre-drain-obligation";
        let request = random()?;
        let object = random()?;
        let body =
            admission::reserve_body(object, bytes.len() as u32, p::hash(bytes, &f.metrics), 140);
        let ticket = dispatch(1, request, &body, true)?;
        assert!(ticket.len() == admission::TICKET_LEN);
        let intent = f.intent(2)?;
        let reservation = if departing {
            None
        } else {
            Some(f.reserve(2, &intent, m::finite_import_maximum())?)
        };
        let draining = if departing {
            store
                .migration_drain_departing(&f.credentials[actor].maintenance, &intent, &f.proof)
                .map(|_| ())
        } else {
            store
                .migration_freeze(
                    &f.credentials[actor].maintenance,
                    &intent,
                    reservation.as_ref().ok_or(Error::Invalid)?,
                    &f.proof,
                )
                .map(|_| ())
        };
        assert!(matches!(draining, Err(Error::Busy)));
        let before = f.accounting(actor)?.encode();
        // This exact pre-DRAIN reservation already exists. Returning its old
        // ticket must precede the new-admission barrier, just as in S10.
        assert!(dispatch(1, request, &body, true)? == ticket);
        let mut changed = body.clone();
        changed[0] ^= 1;
        assert!(matches!(
            dispatch(1, request, &changed, true),
            Err(Error::ImmutableConflict)
        ));
        assert!(matches!(
            dispatch(1, random()?, &body, true),
            Err(Error::Stale)
        ));
        assert!(matches!(
            dispatch(6, request, &ticket, true),
            Err(Error::Stale)
        ));
        assert!(f.accounting(actor)?.encode() == before);
        let mut materialize = ticket.clone();
        materialize.extend(bytes);
        let completed = dispatch(2, request, &materialize, true)?;
        let receipt = p::Receipt::verify(
            &completed,
            &store.pin(),
            &f.enrollment.namespaces[actor],
            &object,
            &f.metrics,
        )?;
        receipt.verify_bytes(bytes, &f.metrics)?;
        let completed_accounting = f.accounting(actor)?.encode();
        assert!(dispatch(1, request, &body, true)? == ticket);
        assert!(dispatch(2, request, &materialize, true)? == completed);
        assert!(f.accounting(actor)?.encode() == completed_accounting);
        let inventory = if departing {
            store
                .migration_drain_departing(&f.credentials[actor].maintenance, &intent, &f.proof)?
                .inventory
        } else {
            store
                .migration_freeze(
                    &f.credentials[actor].maintenance,
                    &intent,
                    reservation.as_ref().ok_or(Error::Invalid)?,
                    &f.proof,
                )?
                .inventory
        };
        assert!(
            inventory
                .items
                .iter()
                .any(|entry| entry.kind == w::OBJECT && entry.key == object)
        );
        assert!(wire(inventory.counts())?.completion_objects == 0);
        let frozen_accounting = f.accounting(actor)?.encode();
        assert!(matches!(
            dispatch(1, request, &body, true),
            Err(Error::Stale)
        ));
        assert!(matches!(
            dispatch(1, request, &changed, true),
            Err(Error::Stale)
        ));
        assert!(matches!(
            dispatch(1, random()?, &body, true),
            Err(Error::Stale)
        ));
        assert!(matches!(
            dispatch(2, random()?, &materialize, true),
            Err(Error::Stale)
        ));
        if departing {
            // Existing completed-receipt retrieval after a departing own view
            // already works and cannot materialize a new object after the cut.
            assert!(dispatch(2, request, &materialize, true)? == completed);
        } else {
            assert!(matches!(
                dispatch(2, request, &materialize, true),
                Err(Error::Stale)
            ));
        }
        // Preserve the existing legacy exact-retry ordering for retained DATA;
        // only the S13 arrangement dispatch is fenced at the final cut.
        assert!(dispatch(1, request, &body, false)? == ticket);
        assert!(dispatch(2, request, &materialize, false)? == completed);
        store.audit()?;
        assert!(f.accounting(actor)?.encode() == frozen_accounting);
    }
    Ok(())
}
