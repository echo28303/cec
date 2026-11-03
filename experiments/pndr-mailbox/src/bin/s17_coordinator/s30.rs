//! Original-enrollment replacement adapter. Administrative enrollment is an
//! offline pre-loss operation. Recovery opens only the surviving/standby stores
//! and authenticates all current data through their ordinary service APIs.
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use m::pndr_directory as d;
use pndr_mailbox::{migration as m, migration::wire as aw, migration_client as mc};

const PLAN: &[u8] = b"PNDRS30PLAN\x01";
const BOOT: &[u8] = b"PNDRS30BOOT\x01";
const NAM_BOOT: &[u8] = b"PNDRS30BOOT\x02";
const NAM_NAMES: [&str; 4] = ["q/s", "q/r", "p/r", "p/s"];
fn nam_migratable(name: &str) -> bool {
    matches!(name, "q/s" | "q/r")
}
fn nam_root(path: &Path) -> bool {
    path.as_os_str() == Path::new(l::PRIVATE_NAM_S09).as_os_str()
}
const NAMES: [&str; 5] = ["q/s", "p/r", "q/r", "r/s", "p/s"];
const BOOT_LIMIT: usize = 256 * 1024;
pub(super) fn is_root(path: &Path) -> bool {
    [
        l::PRIVATE_S30,
        l::PRIVATE_NAM_S09,
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-b-absent-02",
        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-01",
    ]
    .iter()
    .any(|root| path == Path::new(root))
}

struct Namespace {
    name: String,
    enrollment: aw::Enrollment,
    directory: Vec<u8>,
    domains: [p::Id; 4],
    services: [Service; 4],
    credentials: [m::MigrationCredentials; 4],
    configs: [Vec<u8>; 4],
}
struct Bootstrap {
    nam: bool,
    route_keys: Option<[p::Id; 2]>,
    primary: usize,
    home: Zeroizing<Vec<u8>>,
    namespaces: Vec<Namespace>,
}
pub(super) struct Context {
    bootstrap: Bootstrap,
    proofs: Vec<aw::AnchorProof>,
    selected_enrollment: Vec<u8>,
}
fn wire<T>(value: aw::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Denied)
}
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
fn anchor(ns: &Namespace, proof: &aw::AnchorProof, now: u64) -> Result<aw::NativeAnchor> {
    let mut trust = d::DirectoryTrust::from_retained(
        ns.enrollment.network,
        ns.enrollment.directory_key,
        &ns.directory,
    )
    .map_err(|_| Error::Denied)?;
    wire(proof.verify(&ns.enrollment, &mut trust, now))
}
fn pair_for_slot(e: &aw::Enrollment, slot: usize) -> w::Pair {
    w::Pair {
        capacity: e.capacity,
        original: e.original,
        domains: [e.domains[slot].clone(), e.domains[(slot + 1) % 4].clone()],
    }
}
fn encode_bootstrap(boot: &Bootstrap) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(if boot.nam { NAM_BOOT } else { BOOT }.to_vec());
    l::blob(
        &mut out,
        &wire(boot.namespaces[boot.primary].enrollment.encode())?,
    )?;
    l::blob(&mut out, &boot.home)?;
    if boot.nam {
        for key in boot.route_keys.ok_or(Error::Denied)? {
            out.extend(key);
        }
    }
    out.push(boot.namespaces.len() as u8);
    for ns in &boot.namespaces {
        l::blob(&mut out, ns.name.as_bytes())?;
        l::blob(&mut out, &wire(ns.enrollment.encode())?)?;
        l::blob(&mut out, &ns.directory)?;
        for slot in 0..4 {
            out.extend(ns.domains[slot]);
            let mut scope = Zeroizing::new(Vec::new());
            let mut service = service_copy(&ns.services[slot]);
            if (boot.nam && !nam_migratable(&ns.name))
                || ns.name == "p/s"
                || (matches!(ns.name.as_str(), "q/s" | "r/s")
                    && ns.enrollment != boot.namespaces[boot.primary].enrollment)
            {
                service.recovery = service.read.clone();
            }
            s19::save_sender(&mut scope, &service)?;
            l::blob(&mut out, &scope)?;
            if boot.nam && !nam_migratable(&ns.name) {
                // Retained dependencies grant discovery only: Bob cannot migrate
                // Alice's archive or acquire her financial writer.
                l::blob(&mut out, ns.credentials[slot].discovery.bytes())?;
            } else {
                l::blob(&mut out, &ns.credentials[slot].encode()?)?;
            }
            if ns.enrollment == boot.namespaces[boot.primary].enrollment {
                l::blob(&mut out, &ns.configs[slot])?;
            } else if ns.configs[slot].starts_with(b"PNDRS30BF1") {
                l::blob(&mut out, &ns.configs[slot])?;
            } else {
                let full =
                    pndr_mailbox::pndr_s28_grant::parse_s30_archive_config(&ns.configs[slot])
                        .map_err(|_| Error::Denied)?;
                let mut base = b"PNDRS30BF1".to_vec();
                l::blob(&mut base, full.base)?;
                l::blob(&mut out, &base)?;
            }
        }
    }
    l::need(out.len() <= BOOT_LIMIT)?;
    Ok(out)
}
fn parse_bootstrap(raw: &[u8], now: u64) -> Result<Bootstrap> {
    parse_bootstrap_at(raw, Some(now))
}
// Historical sealed enrollment DATA cannot establish current selection. Its
// consumers must independently verify a fresh public directory before use.
fn parse_bootstrap_historical(raw: &[u8]) -> Result<Bootstrap> {
    parse_bootstrap_at(raw, None)
}
fn parse_bootstrap_at(raw: &[u8], now: Option<u64>) -> Result<Bootstrap> {
    let mut r = l::Cursor::new(raw);
    let nam = raw.starts_with(NAM_BOOT);
    r.tag(if nam { NAM_BOOT } else { BOOT })?;
    let primary = wire(aw::Enrollment::parse(r.blob(4096)?))?;
    let home = Zeroizing::new(r.blob(16384)?.to_vec());
    let route_keys = if nam {
        Some([r.array()?, r.array()?])
    } else {
        None
    };
    l::need(route_keys.is_none_or(|keys| keys.iter().all(|key| *key != [0; 32])))?;
    let names: &[&str] = if nam { &NAM_NAMES } else { &NAMES };
    l::need(r.byte()? == names.len() as u8)?;
    let mut namespaces = Vec::new();
    for &name in names {
        l::need(r.blob(16)? == name.as_bytes())?;
        let enrollment = wire(aw::Enrollment::parse(r.blob(4096)?))?;
        l::need(
            enrollment.capacity == w::Capacity::S28LocalV1 && enrollment.network == primary.network,
        )?;
        let directory = r.blob(d::MAX_ROSTER_BYTES)?.to_vec();
        let mut trust = d::DirectoryTrust::new(enrollment.network, enrollment.directory_key)
            .map_err(|_| Error::Denied)?;
        let time = match now {
            Some(time) => time,
            None => directory_body(&directory)?.not_before,
        };
        let verified = trust.verify(&directory, time).map_err(|_| Error::Denied)?;
        wire(enrollment.verify_directory(verified, time))?;
        let mut domains = [[0; 32]; 4];
        let mut services = Vec::new();
        let mut credentials = Vec::new();
        let mut configs = Vec::new();
        for slot in 0..4 {
            domains[slot] = r.array()?;
            l::need(domains[slot] != [0; 32] && !domains[..slot].contains(&domains[slot]))?;
            let mut scope = l::Cursor::new(r.blob(16384)?);
            let service = s19::load_sender_scoped(
                &mut scope,
                &pair_for_slot(&enrollment, slot),
                0,
                &Metrics::default(),
                if (nam && !nam_migratable(name))
                    || name == "p/s"
                    || (matches!(name, "q/s" | "r/s") && enrollment != primary)
                {
                    j::READ
                } else {
                    j::RECOVERY
                },
            )?;
            scope.end()?;
            l::need(
                service.enrollment.namespace == enrollment.namespaces[slot]
                    && service.enrollment.identity(&Metrics::default())
                        == enrollment.domains[slot].enrollment,
            )?;
            let credential = if nam && !nam_migratable(name) {
                let discovery = m::Capability13::parse(r.blob(2048)?, service.catalog.pin())?;
                l::need(
                    discovery.right() == m::DISCOVERY
                        && discovery.enrollment() == wire(enrollment.identity())?
                        && discovery.namespace() == enrollment.namespaces[slot],
                )?;
                m::MigrationCredentials {
                    enrollment: wire(enrollment.identity())?,
                    slot: slot as u8,
                    namespace: enrollment.namespaces[slot],
                    maintenance: discovery.clone(),
                    discovery,
                }
            } else {
                m::MigrationCredentials::parse(r.blob(2048)?, service.catalog.pin())?
            };
            l::need(
                credential.slot as usize == slot
                    && credential.enrollment == wire(enrollment.identity())?
                    && credential.namespace == enrollment.namespaces[slot],
            )?;
            services.push(service);
            credentials.push(credential);
            let config = r.blob(16384)?.to_vec();
            l::need(
                (enrollment != primary && config.starts_with(b"PNDRS30BF1"))
                    || (enrollment == primary && config.starts_with(b"PNDRS30CF1")),
            )?;
            configs.push(config);
        }
        namespaces.push(Namespace {
            name: name.into(),
            enrollment,
            directory,
            domains,
            services: services.try_into().map_err(|_| Error::Invalid)?,
            credentials: credentials.try_into().map_err(|_| Error::Invalid)?,
            configs: configs.try_into().map_err(|_| Error::Invalid)?,
        });
    }
    r.end()?;
    let primary = namespaces
        .iter()
        .position(|ns| ns.enrollment == primary)
        .ok_or(Error::Denied)?;
    l::need(if nam {
        primary == 0
    } else {
        matches!(primary, 0 | 3)
    })?;
    if nam {
        l::need(
            namespaces[0].enrollment.original == namespaces[1].enrollment.original
                && namespaces[2].enrollment.original == namespaces[3].enrollment.original
                && namespaces[0].enrollment.original != namespaces[2].enrollment.original,
        )?;
        let mut kit = l::Cursor::new(&home);
        kit.tag(b"PNDRS19SK\x01")?;
        for index in [0, 2] {
            let pair = checked(w::Pair::parse_for_capacity(
                kit.blob(4096)?,
                w::Capacity::S28LocalV1,
            ))?;
            l::need(
                pair == wire(
                    wire(aw::Arrangement::genesis(&namespaces[index].enrollment))?
                        .pair(&namespaces[index].enrollment),
                )?,
            )?;
        }
    }
    Ok(Bootstrap {
        nam,
        route_keys,
        primary,
        home,
        namespaces,
    })
}
fn directory_body(raw: &[u8]) -> Result<d::Roster> {
    let body = raw
        .get(..raw.len().checked_sub(64).ok_or(Error::Invalid)?)
        .ok_or(Error::Invalid)?;
    d::Roster::parse(body).map_err(|_| Error::Denied)
}
fn verify_current_directory(ns: &Namespace, raw: &[u8], time: u64) -> Result<()> {
    let mut trust = d::DirectoryTrust::from_retained(
        ns.enrollment.network,
        ns.enrollment.directory_key,
        &ns.directory,
    )
    .map_err(|_| Error::Denied)?;
    let verified = trust.verify(raw, time).map_err(|_| Error::Denied)?;
    wire(ns.enrollment.verify_directory(verified, time))?;
    let new = directory_body(raw)?;
    let mut expected = directory_body(&ns.directory)?;
    expected.generation = new.generation;
    expected.not_before = new.not_before;
    expected.expires_at = new.expires_at;
    l::need(
        expected
            .encode_for_capacity(ns.enrollment.capacity)
            .map_err(|_| Error::Denied)?
            == raw[..raw.len() - 64],
    )
}
fn stable_bootstrap(path: &Path, raw: &[u8]) -> Result<()> {
    l::need(raw.len() <= BOOT_LIMIT)?;
    if !path.try_exists().map_err(|_| Error::StorageUnavailable)? {
        l::write(path, raw)?;
    }
    // The five scoped enrollments exceed the small-record s26::stable limit.
    // Retained bootstrap bytes still have to match exactly on every retry.
    l::need(l::read(path, BOOT_LIMIT)?.as_slice() == raw)
}
fn stable_proof(path: &Path, raw: &[u8]) -> Result<()> {
    l::need(raw.len() <= aw::MAX_PROOF_BYTES)?;
    if !path.try_exists().map_err(|_| Error::StorageUnavailable)? {
        l::write(path, raw)?;
    }
    l::need(l::read(path, aw::MAX_PROOF_BYTES)?.as_slice() == raw)
}
fn now(clock: &Path) -> Result<u64> {
    Ok(u64::from_be_bytes(
        l::read(clock, 8)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    ))
}
fn root(path: &Path) -> Result<()> {
    l::need(is_root(path))?;
    pndr_mailbox::private_root(path).map(|_| ())
}
struct EnrollmentStage {
    phase: &'static str,
    scope: usize,
    slot: usize,
}
fn enroll(root_path: &Path, clock: &Path) -> Result<()> {
    let mut stage = EnrollmentStage {
        phase: "INPUTS",
        scope: NAMES.len(),
        slot: 4,
    };
    enroll_at(root_path, clock, &mut stage).inspect_err(|error| {
        eprintln!(
            "S30_ENROLLMENT_FAIL stage={} scope={} slot={} class={}",
            stage.phase, stage.scope, stage.slot, *error as u8
        )
    })
}
fn validate_directory(raw: &[u8], enrollment: &aw::Enrollment, time: u64) -> Result<()> {
    let mut trust = d::DirectoryTrust::new(enrollment.network, enrollment.directory_key)
        .map_err(|_| Error::Denied)?;
    let verified = trust.verify(raw, time).map_err(|_| Error::Denied)?;
    wire(enrollment.verify_directory(verified, time))
}
fn retained_directory(
    root_path: &Path,
    enrollment: &aw::Enrollment,
    source: &l::Original,
    clock: &Path,
    time: u64,
) -> Result<Option<Vec<u8>>> {
    let path = root_path.join("original-replacement-directory");
    if path.exists() {
        let raw = l::read(&path, d::MAX_ROSTER_BYTES)?.to_vec();
        validate_directory(&raw, enrollment, time)?;
        return Ok(Some(raw));
    }
    // A previous partial enrollment may already have published its canonical
    // signed directory. Recover those exact bytes through the authenticated
    // source registry; signing another body at generation one is forbidden.
    let store = Store::open_with_clock(
        &source.root,
        Arc::new(Metrics::default()),
        Arc::new(l::LogicalClock(clock.to_owned())),
    )?;
    let credentials = store.enroll_migration(
        enrollment,
        0,
        m::MigrationProfile::for_capacity(enrollment.capacity),
    )?;
    let response = store.migration_discover(&credentials.discovery)?;
    let mut r = l::Cursor::new(&response);
    l::need(wire(aw::Enrollment::parse(r.blob(16384)?))? == *enrollment)?;
    let proof = r.blob(aw::MAX_PROOF_BYTES)?;
    let count = r.byte()?;
    l::need(count <= 2)?;
    for _ in 0..count {
        r.blob(aw::MAX_WIRE_BYTES)?;
    }
    r.end()?;
    if proof.is_empty() {
        return Ok(None);
    }
    let proof = wire(aw::AnchorProof::parse(proof))?;
    let mut trust = d::DirectoryTrust::new(enrollment.network, enrollment.directory_key)
        .map_err(|_| Error::Denied)?;
    let anchor = wire(proof.verify(enrollment, &mut trust, time))?;
    l::need(anchor.arrangement_generation() == 0)?;
    wire(anchor.activation_state())?;
    s26::stable(&path, &proof.directory)?;
    Ok(Some(proof.directory))
}
fn enroll_at(root_path: &Path, clock: &Path, stage: &mut EnrollmentStage) -> Result<()> {
    root(root_path)?;
    l::need(clock == root_path.join("clock"))?;
    let home = l::read(&root_path.join("q/original-recovery-kit"), 16384)?;
    let nam = nam_root(root_path);
    let onward = l::read(
        &root_path.join(if nam {
            "p/original-recovery-kit"
        } else {
            "r/original-recovery-kit"
        }),
        16384,
    )?;
    let parse_pair = |raw: &[u8]| -> Result<w::Pair> {
        let mut r = l::Cursor::new(raw);
        r.tag(b"PNDRS19SK\x01")?;
        checked(w::Pair::parse_for_capacity(
            r.blob(4096)?,
            w::Capacity::S28LocalV1,
        ))
    };
    let q_pair = parse_pair(&home)?;
    let r_pair = parse_pair(&onward)?;
    let p_home = l::read(&root_path.join("p/original-recovery-kit"), 16384)?;
    let p_pair = parse_pair(&p_home)?;
    let q_original = l::reopen_s28_domain(&root_path.join("q/sa"), clock)?;
    let q_native = {
        let store = Store::open_with_clock(
            &q_original.root,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.to_owned())),
        )?;
        let history = store.publication_history_data()?;
        let first = history.first().ok_or(Error::MissingObject)?;
        certificate(&q_pair, first)?;
        l::need(first.statement.kind == w::PUBLISH)?;
        first.statement.native.clone()
    };
    let r_original =
        l::reopen_s28_domain(&root_path.join(if nam { "p/sa" } else { "r/sa" }), clock)?;
    let r_native = {
        let store = Store::open_with_clock(
            &r_original.root,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.to_owned())),
        )?;
        let history = store.publication_history_data()?;
        let first = history.first().ok_or(Error::MissingObject)?;
        certificate(&r_pair, first)?;
        l::need(first.statement.kind == w::PUBLISH)?;
        first.statement.native.clone()
    };
    let p_original = l::reopen_s28_domain(&root_path.join("p/sa"), clock)?;
    let p_native = {
        let store = Store::open_with_clock(
            &p_original.root,
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.to_owned())),
        )?;
        let history = store.publication_history_data()?;
        let first = history.first().ok_or(Error::MissingObject)?;
        certificate(&p_pair, first)?;
        l::need(first.statement.kind == w::PUBLISH)?;
        first.statement.native.clone()
    };
    let time = now(clock)?;
    let origin = u64::from_be_bytes(
        l::read(&root_path.join("funding-origin"), 8)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    let until = origin
        .checked_add(w::S28Local::FUNDED_SECONDS)
        .ok_or(Error::Invalid)?;
    let authority = SigningKey::from_bytes(&*s26::retained_random(
        &root_path.join("directory-authority"),
    )?);
    let seeds = [
        *s26::retained_random(&root_path.join("service-c"))?,
        *s26::retained_random(&root_path.join("service-d"))?,
    ];
    let domains = [
        *s26::retained_random(&root_path.join("domain-a"))?,
        *s26::retained_random(&root_path.join("domain-b"))?,
        *s26::retained_random(&root_path.join("domain-c"))?,
        *s26::retained_random(&root_path.join("domain-d"))?,
    ];
    let mut namespaces = Vec::new();
    let names: &[&str] = if nam { &NAM_NAMES } else { &NAMES };
    for (index, &name) in names.iter().enumerate() {
        stage.scope = index;
        stage.phase = "PROVISION_NAMESPACE";
        let old_pair = if nam {
            if nam_migratable(name) {
                &q_pair
            } else {
                &p_pair
            }
        } else if index < 2 {
            &q_pair
        } else if index < 4 {
            &r_pair
        } else {
            &p_pair
        };
        let paths: [PathBuf; 4] = std::array::from_fn(|slot| {
            root_path.join(format!("{name}{}", (b'a' + slot as u8) as char))
        });
        let mut originals = Vec::new();
        for slot in 0..4 {
            stage.slot = slot;
            originals.push(if slot < 2 {
                l::reopen_s28_domain(&paths[slot], clock)?
            } else {
                s26::domain(
                    &paths[slot],
                    old_pair.original[..32]
                        .try_into()
                        .map_err(|_| Error::Invalid)?,
                    if nam_migratable(name) || (!nam && index < 2) {
                        q_original.enrollment.lane.writer_session
                    } else if !nam && index < 4 {
                        r_original.enrollment.lane.writer_session
                    } else {
                        p_original.enrollment.lane.writer_session
                    },
                    clock,
                    &seeds[slot - 2],
                    false,
                )?
            });
        }
        let enrollment = aw::Enrollment {
            capacity: w::Capacity::S28LocalV1,
            original: old_pair.original,
            network: old_pair.original[..32]
                .try_into()
                .map_err(|_| Error::Invalid)?,
            directory_key: authority.verifying_key().to_bytes(),
            domains: std::array::from_fn(|slot| w::Domain {
                service: *originals[slot].catalog.pin().service(),
                key: *originals[slot].catalog.pin().public_key(),
                enrollment: originals[slot].enrollment.identity(&Metrics::default()),
            }),
            namespaces: std::array::from_fn(|slot| *originals[slot].catalog.namespace()),
            initial_slots: [0, 1],
            retention_until: until,
            initial_native: if nam_migratable(name) || (!nam && index < 2) {
                q_native.clone()
            } else if !nam && index < 4 {
                r_native.clone()
            } else {
                p_native.clone()
            },
            initial_writer_generation: originals[0].enrollment.lane.writer_generation,
            initial_session: originals[0].enrollment.lane.writer_session,
        };
        stage.phase = "DIRECTORY";
        stage.slot = 4;
        let directory = if let Some(raw) =
            retained_directory(root_path, &enrollment, &originals[0], clock, time)?
        {
            raw
        } else {
            let maximum = m::finite_import_maximum_for_capacity(enrollment.capacity);
            let roster = d::Roster {
                network: enrollment.network,
                directory_key: enrollment.directory_key,
                generation: 1,
                not_before: time,
                expires_at: time
                    .checked_add(d::MAX_DIRECTORY_LIFETIME_SECONDS)
                    .ok_or(Error::Invalid)?,
                services: std::array::from_fn(|slot| d::Descriptor {
                    slot: slot as u8,
                    service: enrollment.domains[slot].service,
                    public_key: enrollment.domains[slot].key,
                    protocol: d::MAILBOX_PROTOCOL,
                    suite: d::ED25519_SHA256_SUITE,
                    operator: "local-s30".into(),
                    failure_domain: format!("logical-{}", (b'a' + slot as u8) as char),
                    endpoint: format!("bootstrap-{}", (b'a' + slot as u8) as char),
                    limits: d::Limits {
                        objects: maximum.objects + maximum.completion_objects,
                        bytes: maximum.bytes + maximum.completion_bytes,
                        object_bytes: enrollment.capacity.max_object() as u64,
                        catalog_records: maximum.records,
                        control_records: maximum.records,
                        migration_records: maximum.records,
                        completion_objects: maximum.completion_objects,
                        completion_bytes: maximum.completion_bytes,
                        retention_seconds: until - time,
                    },
                }),
            };
            let mut directory = roster
                .encode_for_capacity(enrollment.capacity)
                .map_err(|_| Error::Denied)?;
            let signature =
                authority.sign(&d::signature_message(&directory).map_err(|_| Error::Denied)?);
            directory.extend(signature.to_bytes());
            s26::stable(
                &root_path.join("original-replacement-directory"),
                &directory,
            )?;
            directory
        };
        validate_directory(&directory, &enrollment, time)?;
        stage.phase = "HISTORY_CLOSURE";
        let existing_history = if matches!(name, "q/s" | "r/s" | "p/s") {
            let store = Store::open_with_clock(
                &paths[0],
                Arc::new(Metrics::default()),
                Arc::new(l::LogicalClock(clock.to_owned())),
            )?;
            let history = store.publication_history_data()?;
            l::need(!history.is_empty())?;
            for transaction in &history {
                certificate(old_pair, transaction)?;
            }
            history
        } else {
            Vec::new()
        };
        let proof = aw::AnchorProof {
            enrollment: enrollment.clone(),
            directory: directory.clone(),
            epochs: vec![aw::EpochProof {
                history: existing_history
                    .iter()
                    .map(|transaction| {
                        Ok(aw::HistoryProof {
                            statement: checked(transaction.statement.encode())?,
                            records: transaction
                                .records
                                .iter()
                                .map(|r| r.bytes().to_vec())
                                .collect(),
                        })
                    })
                    .collect::<Result<Vec<_>>>()?,
                transition: None,
            }],
        };
        let mut credentials = Vec::new();
        let mut configs = Vec::new();
        for slot in 0..4 {
            stage.slot = slot;
            stage.phase = "SERVICE_OPEN";
            let store = Store::open_with_clock(
                &paths[slot],
                Arc::new(Metrics::default()),
                Arc::new(l::LogicalClock(clock.to_owned())),
            )?;
            if slot == 1 {
                stage.phase = "RETAIN_TERMINAL";
                for terminal in &existing_history {
                    store.publication_retain_terminal(
                        &originals[slot].credentials.recovery,
                        terminal,
                    )?;
                }
            }
            if slot < 2 {
                stage.phase = "PUBLICATION_CONTEXT";
                store.enroll_publication(
                    &wire(aw::Arrangement::genesis(&enrollment))?
                        .pair(&enrollment)
                        .map_err(|_| Error::Denied)?,
                    slot as u8,
                    [0; 32],
                )?;
            }
            stage.phase = "MIGRATION_CONTEXT";
            let credential = store.enroll_migration(
                &enrollment,
                slot as u8,
                m::MigrationProfile::for_capacity(enrollment.capacity),
            )?;
            if slot < 2 {
                stage.phase = "ACTIVATE";
                store.migration_activate(&credential.maintenance, &proof)?;
            }
            credentials.push(credential);
            stage.phase = "PROJECT";
            let raw = l::read(&paths[slot].join("config"), 16384)?;
            configs.push(if matches!(name, "q/s" | "r/s") {
                pndr_mailbox::pndr_s28_grant::project_s30_archive_config(&raw)
                    .map_err(|_| Error::Denied)?
            } else {
                let original = &originals[slot];
                let base = l::s30_public_funding_base(
                    &raw,
                    &original.catalog,
                    &original.enrollment,
                    &original.credentials.read,
                )?;
                let mut projected = b"PNDRS30BF1".to_vec();
                l::blob(&mut projected, &base)?;
                projected
            });
        }
        namespaces.push(Namespace {
            name: name.into(),
            enrollment,
            directory,
            domains,
            services: originals
                .into_iter()
                .map(service)
                .collect::<Vec<_>>()
                .try_into()
                .map_err(|_| Error::Invalid)?,
            credentials: credentials.try_into().map_err(|_| Error::Invalid)?,
            configs: configs.try_into().map_err(|_| Error::Invalid)?,
        });
    }
    let mut bootstrap = Bootstrap {
        nam,
        route_keys: if nam {
            Some(current_local::nam_replacement_key_digests(root_path)?)
        } else {
            None
        },
        primary: 0,
        home,
        namespaces,
    };
    stage.phase = "SEAL_BOOTSTRAP";
    stage.scope = NAMES.len();
    stage.slot = 4;
    let raw = encode_bootstrap(&bootstrap)?;
    parse_bootstrap(&raw, time)?;
    stable_bootstrap(&root_path.join("q/original-replacement-bootstrap"), &raw)?;
    if nam {
        return Ok(());
    }
    bootstrap.primary = 3;
    bootstrap.home = onward;
    let raw = encode_bootstrap(&bootstrap)?;
    parse_bootstrap(&raw, time)?;
    stable_bootstrap(&root_path.join("r/original-replacement-bootstrap"), &raw)
}

fn clients(ns: &Namespace, maintenance: bool) -> [mc::Client; 4] {
    std::array::from_fn(|slot| mc::Client {
        endpoint: ns.services[slot].endpoint.clone(),
        capability: if maintenance {
            ns.credentials[slot].maintenance.clone()
        } else {
            ns.credentials[slot].discovery.clone()
        },
    })
}
fn current_directory(ns: &Namespace, time: u64) -> Result<Vec<u8>> {
    current_directory_at(ns, time, [2, 3])
}
fn current_directory_at(ns: &Namespace, time: u64, slots: [usize; 2]) -> Result<Vec<u8>> {
    let peers = clients(ns, false);
    let mut directory = None;
    for slot in slots {
        let response = peers[slot].discover()?;
        let mut r = l::Cursor::new(&response);
        l::need(wire(aw::Enrollment::parse(r.blob(16384)?))? == ns.enrollment)?;
        let proof = wire(aw::AnchorProof::parse(r.blob(aw::MAX_PROOF_BYTES)?))?;
        l::need(proof.enrollment == ns.enrollment)?;
        let count = r.byte()?;
        l::need(count <= aw::MAX_REPLACEMENTS as u8)?;
        for _ in 0..count {
            r.blob(aw::MAX_WIRE_BYTES)?;
        }
        r.end()?;
        verify_current_directory(ns, &proof.directory, time)?;
        if let Some(previous) = &directory {
            l::need(previous == &proof.directory)?;
        } else {
            directory = Some(proof.directory);
        }
    }
    directory.ok_or(Error::MissingObject)
}
fn proof_with_directory(
    ns: &Namespace,
    frozen: &aw::AnchorProof,
    directory: &[u8],
    time: u64,
) -> Result<aw::AnchorProof> {
    verify_current_directory(ns, directory, time)?;
    l::need(frozen.enrollment == ns.enrollment)?;
    let mut proof = frozen.clone();
    // Only the public directory changes. In particular the frozen epoch-2
    // prefix, native binding and pre-FENCE writer never adopt DISCOVER history.
    proof.directory = directory.to_vec();
    anchor(ns, &proof, time)?;
    Ok(proof)
}
/// Healthy Alice starts while providers already own their databases. Reuse
/// her originally enrolled signed delivery scopes; never reopen a live Store.
pub(super) fn original_nam_own_receive(driver: &Driver) -> Result<RecipientDelivery> {
    let run = Path::new(l::PRIVATE_NAM_S09);
    let root = run.join("p");
    l::need(driver.sender.work == root.join("send"))?;
    let boot = parse_bootstrap(
        &l::read(&run.join("q/original-replacement-bootstrap"), BOOT_LIMIT)?,
        driver.sender.now()?,
    )?;
    l::need(boot.nam)?;
    let ns = boot
        .namespaces
        .iter()
        .find(|ns| ns.name == "p/r")
        .ok_or(Error::MissingObject)?;
    let pair = wire(wire(aw::Arrangement::genesis(&ns.enrollment))?.pair(&ns.enrollment))?;
    l::need(
        pair.original == driver.sender.pair.original
            && pair
                .domains
                .iter()
                .zip(&driver.sender.pair.domains)
                .all(|(receiving, sender)| {
                    receiving.service == sender.service && receiving.key == sender.key
                }),
    )?;
    let mut original = b"PNDRS17EN\x01".to_vec();
    l::blob(&mut original, &checked(driver.sender.pair.encode())?)?;
    l::blob(&mut original, &checked(pair.encode())?)?;
    for domain in 0..2 {
        enrollment(
            &mut original,
            &ns.services[domain].catalog,
            ns.domains[domain],
        )?;
        enrollment(
            &mut original,
            &driver.sender.services[domain].catalog,
            driver.domains[domain],
        )?;
    }
    // The original own-receive enrollment was retained before protection and K.
    // Matching it prevents a bootstrap path from appointing a different route.
    l::need(l::read(&root.join("own-receive-enrollment"), 16384)?.as_slice() == original)?;
    RecipientDelivery::from_recovery(
        pair,
        [
            delivery_service(&ns.services[0])?,
            delivery_service(&ns.services[1])?,
        ],
        root.join("own-recv"),
        driver.sender.clock.clone(),
        true,
    )
}

pub(super) fn install_original_admission(driver: &mut Driver) -> Result<()> {
    let run = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
    if !is_root(&run) {
        return Ok(());
    }
    let path = run.join("q/original-replacement-bootstrap");
    if !path.try_exists().map_err(|_| Error::StorageUnavailable)? {
        return Ok(());
    }
    let boot = parse_bootstrap(&l::read(&path, BOOT_LIMIT)?, driver.sender.now()?)?;
    if boot.nam && driver.sender.work == run.join("r/send") {
        return Ok(());
    }
    let scope = |pair: &w::Pair, namespaces: [p::Id; 2]| -> Result<&Namespace> {
        let mut selected = None;
        for ns in &boot.namespaces {
            if ns.enrollment.namespaces[..2] != namespaces {
                continue;
            }
            l::need(selected.is_none() && ns.enrollment.initial_slots == [0, 1])?;
            let genesis = wire(aw::Arrangement::genesis(&ns.enrollment))?;
            l::need(wire(genesis.pair(&ns.enrollment))? == *pair)?;
            selected = Some(ns);
        }
        selected.ok_or(Error::Denied)
    };
    let sender = scope(
        &driver.sender.pair,
        driver
            .sender
            .services
            .each_ref()
            .map(|s| s.enrollment.namespace),
    )?;

    let arrangement = wire(wire(aw::Arrangement::genesis(&sender.enrollment))?.identity())?;
    s13::install_admission_context(
        &mut driver.sender,
        arrangement,
        [0, 1].map(|slot| clients(sender, false)[slot].clone()),
        sender.enrollment.retention_until,
    )?;
    let install_recipient = |recipient: &mut RecipientDelivery, required: bool| -> Result<()> {
        let namespaces = recipient
            .services
            .each_ref()
            .map(|service| *service.catalog.namespace());
        if !required
            && !boot
                .namespaces
                .iter()
                .any(|ns| ns.enrollment.namespaces[..2] == namespaces)
        {
            return Ok(());
        }
        let ns = scope(&recipient.pair, namespaces)?;
        recipient.admission = Some((
            wire(wire(aw::Arrangement::genesis(&ns.enrollment))?.identity())?,
            [0, 1].map(|slot| clients(ns, false)[slot].clone()),
        ));
        Ok(())
    };
    install_recipient(&mut driver.recipient, true)?;
    if let Some(own) = driver.own_receive.as_mut() {
        install_recipient(own, false)?;
    }
    for route in driver.routes.values_mut() {
        install_recipient(&mut route.recipient, false)?;
    }
    Ok(())
}
fn discovered(
    ns: &Namespace,
    survivor: u8,
    time: u64,
    stage: &mut EnrollmentStage,
) -> Result<aw::AnchorProof> {
    l::need(survivor < 2)?;
    discovered_at(ns, Some(1 - survivor as usize), time, stage)
}
fn discovered_at(
    ns: &Namespace,
    absent: Option<usize>,
    time: u64,
    stage: &mut EnrollmentStage,
) -> Result<aw::AnchorProof> {
    let mut selected: Option<aw::AnchorProof> = None;
    for (slot, client) in clients(ns, false).into_iter().enumerate() {
        // The lost original member is outside the recovery input boundary.
        // Do not inspect its socket or require its parent directory to exist.
        if Some(slot) == absent {
            continue;
        }
        stage.slot = slot;
        stage.phase = "DISCOVER_REQUEST";
        let response = match client.discover() {
            Ok(raw) => raw,
            Err(Error::StorageUnavailable) => continue,
            Err(error) => return Err(error),
        };
        stage.phase = "DISCOVER_RESPONSE";
        let mut r = l::Cursor::new(&response);
        l::need(wire(aw::Enrollment::parse(r.blob(16384)?))? == ns.enrollment)?;
        let raw = r.blob(aw::MAX_PROOF_BYTES)?;
        let count = r.byte()?;
        l::need(count <= 2)?;
        for _ in 0..count {
            r.blob(aw::MAX_WIRE_BYTES)?;
        }
        r.end()?;
        if raw.is_empty() {
            continue;
        }
        stage.phase = "DISCOVER_PROOF";
        let proof = wire(aw::AnchorProof::parse(raw))?;
        let candidate = anchor(ns, &proof, time)?;
        if let Some(previous) = &selected {
            stage.phase = "DISCOVER_COMPARE";
            let old = anchor(ns, previous, time)?;
            if candidate.arrangement_generation() == old.arrangement_generation() {
                l::need(candidate.arrangement_identity() == old.arrangement_identity())?;
                for (domain, floor) in old.floors().iter().enumerate() {
                    l::need(
                        candidate.covers_position(
                            old.arrangement_identity(),
                            old.arrangement_generation(),
                            domain as u8,
                            floor.revision,
                            floor.cut,
                        ) || old.covers_position(
                            candidate.arrangement_identity(),
                            candidate.arrangement_generation(),
                            domain as u8,
                            candidate.floors()[domain].revision,
                            candidate.floors()[domain].cut,
                        ),
                    )?;
                }
                let extent = |p: &aw::AnchorProof| {
                    p.epochs
                        .last()
                        .map(|e| {
                            (
                                e.history.len(),
                                e.history.last().map(|h| h.records.len()).unwrap_or(0),
                            )
                        })
                        .unwrap_or((0, 0))
                };
                if extent(&proof) <= extent(previous) {
                    continue;
                }
            } else if candidate.arrangement_generation() < old.arrangement_generation() {
                l::need(old.contains_arrangement(
                    candidate.arrangement_identity(),
                    candidate.arrangement_generation(),
                ))?;
                continue;
            } else {
                l::need(candidate.contains_arrangement(
                    old.arrangement_identity(),
                    old.arrangement_generation(),
                ))?;
            }
        }
        selected = Some(proof);
    }
    selected.ok_or(Error::StorageUnavailable)
}
fn advance_ancestry(
    ns: &Namespace,
    original: &aw::AnchorProof,
    current: &aw::AnchorProof,
    time: u64,
) -> Result<()> {
    let previous = anchor(ns, original, time)?;
    let selected = anchor(ns, current, time)?;
    l::need(
        previous.arrangement_generation() == 1
            && selected_slots(ns, original, time)? == [1, 2]
            && selected.contains_arrangement(previous.arrangement_identity(), 1)
            && original.epochs.first() == current.epochs.first(),
    )
}
fn advance_namespace(
    ns: &Namespace,
    initial_work: &Path,
    work: &Path,
    maximum: aw::Counts,
    time: u64,
    stage: &mut EnrollmentStage,
) -> Result<aw::AnchorProof> {
    wire(maximum.validate_for_capacity(ns.enrollment.capacity))?;
    l::need(maximum.completion_objects == 0 && maximum.completion_bytes == 0)?;
    let leaf = ns.name.replace('/', "-");
    let initial = wire(aw::AnchorProof::parse(&l::read(
        &initial_work.join(format!("selected-{leaf}")),
        aw::MAX_PROOF_BYTES,
    )?))?;
    let selected_path = work.join(format!("selected-{leaf}"));
    if selected_path.exists() {
        let selected = wire(aw::AnchorProof::parse(&l::read(
            &selected_path,
            aw::MAX_PROOF_BYTES,
        )?))?;
        advance_ancestry(ns, &initial, &selected, time)?;
        l::need(
            anchor(ns, &selected, time)?.arrangement_generation() == 2
                && selected_slots(ns, &selected, time)? == [2, 3],
        )?;
        return Ok(selected);
    }
    let source_path = work.join(format!("migration-{leaf}-source-proof"));
    let intent_path = work.join(format!("migration-{leaf}-intent"));
    let reservation_path = work.join(format!("migration-{leaf}-reservation"));
    let source = if source_path.exists() {
        wire(aw::AnchorProof::parse(&l::read(
            &source_path,
            aw::MAX_PROOF_BYTES,
        )?))?
    } else {
        let source = discovered_at(ns, Some(0), time, stage)?;
        advance_ancestry(ns, &initial, &source, time)?;
        l::need(anchor(ns, &source, time)?.arrangement_generation() == 1)?;
        stable_proof(&source_path, &wire(source.encode())?)?;
        source
    };
    advance_ancestry(ns, &initial, &source, time)?;
    l::need(anchor(ns, &source, time)?.arrangement_generation() == 1)?;
    let maintenance = clients(ns, true);
    let resume = if intent_path.exists() {
        let intent = wire(aw::MigrationIntent::parse(&l::read(&intent_path, 4096)?))?;
        l::need(
            intent.survivor == 2
                && intent.target == 3
                && intent.old.generation == 1
                && intent.new.generation == 2,
        )?;
        stage.slot = intent.target as usize;
        let reservation = wire(aw::Record::parse(
            &l::read(&reservation_path, 1024)?,
            &ns.enrollment,
        ))?;
        l::need(reservation.fields().counts == maximum)?;
        Some((intent, reservation))
    } else {
        None
    };
    if resume.is_none() {
        let audit = m::Audit13::parse(&clients(ns, false)[2].call(m::AUDIT, &[])?)?;
        mc::native_quiescent_preflight_for_capacity(
            &audit,
            anchor(ns, &source, time)?.arrangement_identity(),
            ns.enrollment.capacity,
        )?;
        l::need(audit.objects <= maximum.objects && audit.bytes <= maximum.bytes)?;
    }
    stage.phase = "SECOND_MIGRATION";
    let mut progress = |_: mc::Progress, intent: &aw::MigrationIntent, reservation: &aw::Record| {
        stage.slot = intent.target as usize;
        s26::stable(&intent_path, &wire(intent.encode())?)?;
        s26::stable(&reservation_path, reservation.bytes())
    };
    let transition = if let Some((intent, reservation)) = resume {
        mc::complete(
            &ns.enrollment,
            &source,
            &maintenance,
            &intent,
            &reservation,
            &mut progress,
        )?
    } else {
        let mut trust = d::DirectoryTrust::from_retained(
            ns.enrollment.network,
            ns.enrollment.directory_key,
            &ns.directory,
        )
        .map_err(|_| Error::Denied)?;
        let directory = trust
            .verify(&ns.directory, time)
            .map_err(|_| Error::Denied)?;
        let mut requirements = mc::native_quiescent_requirements_for_capacity(
            ns.enrollment.capacity,
            ns.enrollment
                .retention_until
                .checked_sub(time)
                .ok_or(Error::Busy)?,
        );
        requirements.objects = maximum.objects.max(requirements.completion_objects);
        requirements.bytes = maximum.bytes.max(requirements.completion_bytes);
        requirements.object_bytes =
            (ns.enrollment.capacity.max_object() as u64).min(requirements.bytes);
        requirements.catalog_records = m::FINITE_IMPORT_RECORDS;
        requirements.control_records = m::FINITE_IMPORT_RECORDS;
        requirements.migration_records = m::FINITE_IMPORT_RECORDS;
        let request = *s26::retained_random(&work.join(format!("migration-{leaf}-request")))?;
        mc::replace(
            &ns.enrollment,
            directory,
            &source,
            2,
            &maintenance,
            maximum,
            &requirements,
            time,
            request,
            &mut progress,
        )?
    };
    let selected = transition.proof;
    advance_ancestry(ns, &initial, &selected, time)?;
    l::need(
        anchor(ns, &selected, time)?.arrangement_generation() == 2
            && selected_slots(ns, &selected, time)? == [2, 3],
    )?;
    stable_proof(&selected_path, &wire(selected.encode())?)?;
    Ok(selected)
}
fn advance(r: &mut l::Cursor<'_>) -> Result<()> {
    let root_path = r.path()?;
    let clock = r.path()?;
    let work = r.path()?;
    let bootstrap = r.path()?;
    let mut maxima = Vec::new();
    for _ in NAMES {
        maxima.push(aw::Counts {
            objects: u64::from_be_bytes(r.array()?),
            bytes: u64::from_be_bytes(r.array()?),
            records: u64::from_be_bytes(r.array()?),
            metadata_bytes: u64::from_be_bytes(r.array()?),
            completion_objects: u64::from_be_bytes(r.array()?),
            completion_bytes: u64::from_be_bytes(r.array()?),
        });
    }
    r.end()?;
    root(&root_path)?;
    l::need(
        root_path == Path::new(l::PRIVATE_S30)
            && clock == root_path.join("clock")
            && work == root_path.join("recovery/q/arrangement-2"),
    )?;
    let boot = parse_bootstrap(&l::read(&bootstrap, BOOT_LIMIT)?, now(&clock)?)?;
    l::need(boot.primary == 0)?;
    s26::directory(&work)?;
    let mut stage = EnrollmentStage {
        phase: "SECOND_INPUTS",
        scope: 5,
        slot: 4,
    };
    for (index, ns) in boot.namespaces.iter().enumerate() {
        stage.scope = index;
        advance_namespace(
            ns,
            &root_path.join("recovery/q"),
            &work,
            maxima[index],
            now(&clock)?,
            &mut stage,
        )
        .inspect_err(|error| {
            eprintln!(
                "S30_ADVANCE_FAIL stage={} scope={} slot={} class={}",
                stage.phase, stage.scope, stage.slot, *error as u8
            )
        })?;
    }
    s26::stable(
        &work.join("all-five-selected"),
        b"S30_GENERATION_2_ALL_FIVE_SELECTED_NO_WRITER\n",
    )
}
fn admit_bookkeeping(r: &mut l::Cursor<'_>) -> Result<()> {
    let root_path = r.path()?;
    let clock = r.path()?;
    let bootstrap = r.path()?;
    r.end()?;
    root(&root_path)?;
    l::need(root_path == Path::new(l::PRIVATE_S30) && clock == root_path.join("clock"))?;
    let boot = parse_bootstrap(&l::read(&bootstrap, BOOT_LIMIT)?, now(&clock)?)?;
    l::need(boot.primary == 0)?;
    let enrollment = &boot.namespaces[4].enrollment;
    let open = || {
        Store::open_with_clock(
            &root_path.join("p/sc"),
            Arc::new(Metrics::default()),
            Arc::new(l::LogicalClock(clock.clone())),
        )
    };
    let store = open()?;
    let profile = store.migration_bookkeeping_profile(enrollment)?;
    let expected = m::MigrationProfile::for_capacity(w::Capacity::S28LocalV1);
    l::need(
        profile.metadata_bytes == expected.metadata_bytes
            && matches!(profile.metadata_records, 4096 | 8192),
    )?;
    if profile.metadata_records == 8192 {
        return Ok(());
    }
    let result = store.grow_migration_bookkeeping(enrollment, expected, 8192);
    match result {
        Ok(()) => {
            let actual = store.migration_bookkeeping_profile(enrollment)?;
            l::need(
                actual.metadata_bytes == expected.metadata_bytes && actual.metadata_records == 8192,
            )
        }
        Err(Error::PersistenceUncertain | Error::ImmutableConflict) => {
            // A lost local acknowledgement permits readback only, never
            // another write or a reset to the expected old profile.
            drop(store);
            let reopened = open()?;
            let actual = reopened.migration_bookkeeping_profile(enrollment)?;
            l::need(
                actual.metadata_bytes == expected.metadata_bytes && actual.metadata_records == 8192,
            )
        }
        Err(error) => Err(error),
    }
}
fn renew_directory(r: &mut l::Cursor<'_>) -> Result<()> {
    let root_path = r.path()?;
    let clock = r.path()?;
    let bootstrap = r.path()?;
    r.end()?;
    root(&root_path)?;
    l::need(root_path == Path::new(l::PRIVATE_S30) && clock == root_path.join("clock"))?;
    let boot = parse_bootstrap_historical(&l::read(&bootstrap, BOOT_LIMIT)?)?;
    l::need(boot.primary == 0)?;
    // This is the retained independent public-directory issuer, never a new
    // key or an owner/provider signing factor. private_read requires 0600,
    // ownership and a regular non-symlink file, and never creates it.
    let seed = l::read(&root_path.join("directory-authority"), 32)?;
    let authority = SigningKey::from_bytes(seed.as_slice().try_into().map_err(|_| Error::Invalid)?);
    let original = &boot.namespaces[0].directory;
    l::need(boot.namespaces.iter().all(|ns| {
        ns.directory == *original
            && ns.enrollment.directory_key == authority.verifying_key().to_bytes()
    }))?;
    let work = root_path.join("recovery/directory-renewal-2");
    s26::directory(&work)?;
    s26::stable(&work.join("previous"), original)?;
    let unsigned_path = work.join("unsigned");
    let time = now(&clock)?;
    let unsigned = if unsigned_path
        .try_exists()
        .map_err(|_| Error::StorageUnavailable)?
    {
        l::read(&unsigned_path, d::MAX_ROSTER_BYTES)?.to_vec()
    } else {
        let mut roster = directory_body(original)?;
        l::need(roster.generation == 1)?;
        roster.generation = 2;
        roster.not_before = time;
        roster.expires_at = time
            .checked_add(d::MAX_DIRECTORY_LIFETIME_SECONDS)
            .ok_or(Error::Invalid)?;
        let body = roster
            .encode_for_capacity(w::Capacity::S28LocalV1)
            .map_err(|_| Error::Denied)?;
        // This fixed unsigned intent is fsynced, including its parent, before
        // the first signature. Reruns cannot select another time for gen2.
        l::write(&unsigned_path, &body)?;
        body
    };
    let roster = d::Roster::parse(&unsigned).map_err(|_| Error::Denied)?;
    let mut expected = directory_body(original)?;
    expected.generation = 2;
    expected.not_before = roster.not_before;
    expected.expires_at = roster.expires_at;
    l::need(
        expected
            .encode_for_capacity(w::Capacity::S28LocalV1)
            .map_err(|_| Error::Denied)?
            == unsigned
            && time >= roster.not_before
            && time < roster.expires_at,
    )?;
    let signed_path = work.join("roster");
    let signed = if signed_path
        .try_exists()
        .map_err(|_| Error::StorageUnavailable)?
    {
        l::read(&signed_path, d::MAX_ROSTER_BYTES)?.to_vec()
    } else {
        let mut raw = unsigned.clone();
        raw.extend(
            authority
                .sign(&d::signature_message(&unsigned).map_err(|_| Error::Denied)?)
                .to_bytes(),
        );
        l::write(&signed_path, &raw)?;
        raw
    };
    l::need(
        signed.get(..signed.len().checked_sub(64).ok_or(Error::Invalid)?)
            == Some(unsigned.as_slice()),
    )?;
    for ns in &boot.namespaces {
        verify_current_directory(ns, &signed, now(&clock)?)?;
        for slot in [2, 3] {
            let path = ns.services[slot].endpoint.parent().ok_or(Error::Denied)?;
            l::need(
                path.starts_with(&root_path) && path.join("m.sock") == ns.services[slot].endpoint,
            )?;
            let store = Store::open_with_clock(
                path,
                Arc::new(Metrics::default()),
                Arc::new(l::LogicalClock(clock.clone())),
            )?;
            store.advance_migration_directory(&ns.enrollment, &ns.directory, &signed)?;
        }
    }
    Ok(())
}
fn selected_slots(ns: &Namespace, proof: &aw::AnchorProof, time: u64) -> Result<[usize; 2]> {
    let verified = anchor(ns, proof, time)?;
    let mut slots = [0; 2];
    for (domain, selected) in verified.pair().domains.iter().enumerate() {
        slots[domain] = ns
            .enrollment
            .domains
            .iter()
            .position(|d| d.service == selected.service)
            .ok_or(Error::Denied)?;
    }
    Ok(slots)
}
fn selected_pair(ns: &Namespace, proof: &aw::AnchorProof, time: u64) -> Result<w::Pair> {
    Ok(anchor(ns, proof, time)?.pair().clone())
}
fn migrate(
    ns: &Namespace,
    survivor: u8,
    work: &Path,
    time: u64,
    stage: &mut EnrollmentStage,
) -> Result<aw::AnchorProof> {
    stage.phase = "RETAINED_SELECTION";
    let retained = work.join(format!("selected-{}", ns.name.replace('/', "-")));
    if retained.exists() {
        let proof = wire(aw::AnchorProof::parse(&l::read(
            &retained,
            aw::MAX_PROOF_BYTES,
        )?))?;
        let verified = anchor(ns, &proof, time)?;
        l::need(
            verified.arrangement_generation() == 1
                && !selected_slots(ns, &proof, time)?.contains(&(1 - survivor as usize)),
        )?;
        return Ok(proof);
    }
    let old = discovered(ns, survivor, time, stage)?;
    stage.phase = "DISCOVERED_ANCHOR";
    let verified = anchor(ns, &old, time)?;
    if verified.arrangement_generation() != 0 {
        l::need(
            verified.arrangement_generation() == 1
                && !selected_slots(ns, &old, time)?.contains(&(1 - survivor as usize)),
        )?;
        stable_proof(&retained, &wire(old.encode())?)?;
        return Ok(old);
    }
    let maximum = m::finite_import_maximum_for_capacity(ns.enrollment.capacity);
    let requirements = d::Requirements {
        objects: maximum.objects + maximum.completion_objects,
        bytes: maximum.bytes + maximum.completion_bytes,
        object_bytes: ns.enrollment.capacity.max_object() as u64,
        // Discovery retains the original separate row-class requirements. The
        // aggregate inventory is separately reserved against the authenticated
        // namespace's actual row/byte profile and funding by the target Store.
        catalog_records: m::FINITE_IMPORT_RECORDS,
        control_records: m::FINITE_IMPORT_RECORDS,
        migration_records: m::FINITE_IMPORT_RECORDS,
        completion_objects: maximum.completion_objects,
        completion_bytes: maximum.completion_bytes,
        retention_seconds: ns
            .enrollment
            .retention_until
            .checked_sub(time)
            .ok_or(Error::Busy)?,
    };
    let intent_path = work.join(format!("migration-{}-intent", ns.name.replace('/', "-")));
    let reserved_path = work.join(format!(
        "migration-{}-reservation",
        ns.name.replace('/', "-")
    ));
    let source_path = work.join(format!(
        "migration-{}-source-proof",
        ns.name.replace('/', "-")
    ));
    let old = if intent_path.exists() {
        stage.phase = "RETAINED_SOURCE_PROOF";
        let retained = wire(aw::AnchorProof::parse(&l::read(
            &source_path,
            aw::MAX_PROOF_BYTES,
        )?))?;
        anchor(ns, &retained, time)?;
        retained
    } else {
        stage.phase = "SAVE_SOURCE_PROOF";
        stable_proof(&source_path, &wire(old.encode())?)?;
        old
    };
    let resume = if intent_path.exists() {
        stage.phase = "RESUME_MIGRATION";
        let intent = wire(aw::MigrationIntent::parse(&l::read(&intent_path, 4096)?))?;
        stage.slot = intent.target as usize;
        let reservation = wire(aw::Record::parse(
            &l::read(&reserved_path, 1024)?,
            &ns.enrollment,
        ))?;
        Some((intent, reservation))
    } else {
        stage.phase = "REPLACE_MIGRATION";
        None
    };
    let mut progress = |_: mc::Progress, intent: &aw::MigrationIntent, reservation: &aw::Record| {
        stage.slot = intent.target as usize;
        s26::stable(&intent_path, &wire(intent.encode())?)?;
        s26::stable(&reserved_path, reservation.bytes())
    };
    let maintenance = clients(ns, true);
    let transition = if let Some((intent, reservation)) = resume {
        mc::complete(
            &ns.enrollment,
            &old,
            &maintenance,
            &intent,
            &reservation,
            &mut progress,
        )?
    } else {
        let mut trust = d::DirectoryTrust::new(ns.enrollment.network, ns.enrollment.directory_key)
            .map_err(|_| Error::Denied)?;
        let directory = trust
            .verify(&ns.directory, time)
            .map_err(|_| Error::Denied)?;
        let request = *s26::retained_random(
            &work.join(format!("migration-{}-request", ns.name.replace('/', "-"))),
        )?;
        mc::replace(
            &ns.enrollment,
            directory,
            &old,
            survivor,
            &maintenance,
            maximum,
            &requirements,
            time,
            request,
            &mut progress,
        )?
    };
    // Both ACTIVATEs and READY's complete actual readback have completed before
    // this immutable selection is used for native restore or later reopen.
    let proof = transition.proof;
    stage.phase = "SAVE_SELECTION";
    stable_proof(&retained, &wire(proof.encode())?)?;
    Ok(proof)
}
fn fetch(service: &Service, receipt: &p::Receipt) -> Result<Vec<u8>> {
    let query = l::random()?;
    let raw = mc::exchange_frame(
        &service.endpoint,
        &p::request(
            2,
            service.catalog.read(),
            query,
            receipt.fields().object,
            &[],
        )?,
    )?;
    let (actual, bytes) = p::verify_get(
        &raw,
        &query,
        service.catalog.namespace(),
        &receipt.fields().object,
        service.catalog.pin(),
        &Metrics::default(),
    )?;
    l::need(actual.bytes() == receipt.bytes())?;
    Ok(bytes)
}
fn fetch_live_batch(service: &Service, receipts: &[&p::Receipt]) -> Result<Vec<Vec<u8>>> {
    if receipts.len() == 1 {
        return Ok(vec![fetch(service, receipts[0])?]);
    }
    let queries = (0..receipts.len())
        .map(|_| l::random())
        .collect::<Result<Vec<_>>>()?;
    let requests = receipts
        .iter()
        .zip(&queries)
        .map(|(receipt, query)| {
            p::request(
                2,
                service.catalog.read(),
                *query,
                receipt.fields().object,
                &[],
            )
        })
        .collect::<Result<Vec<_>>>()?;
    let raw = l::exchange(
        &service.endpoint,
        &p::get_batch_request(&requests)?,
        p::GET_BATCH_MAX_RESPONSE,
    )?;
    let verified = p::verify_get_batch(
        &raw,
        &queries,
        service.catalog.namespace(),
        &receipts
            .iter()
            .map(|receipt| receipt.fields().object)
            .collect::<Vec<_>>(),
        service.catalog.pin(),
        &Metrics::default(),
    )?;
    l::need(verified.len() == receipts.len())?;
    receipts
        .iter()
        .zip(verified)
        .map(|(expected, (actual, bytes))| {
            l::need(actual.bytes() == expected.bytes())?;
            Ok(bytes)
        })
        .collect()
}
fn catalog(service: &Service) -> Result<c::VerifiedCatalogPrefix> {
    delivery::catalog(&service.endpoint, &service.catalog, &Metrics::default())
}
fn original_scope(ns: &Namespace) -> Result<Zeroizing<Vec<u8>>> {
    let mut raw = Zeroizing::new(b"PNDRS17RK\x01".to_vec());
    for s in &ns.services[..2] {
        path_blob(&mut raw, &s.endpoint)?;
        s19::save_catalog(&mut raw, &s.catalog);
    }
    Ok(raw)
}
fn enrollment_bytes(
    boot: &Bootstrap,
    proofs: &[aw::AnchorProof],
    time: u64,
    initial: bool,
) -> Result<Vec<u8>> {
    let primary = boot.primary;
    let sender = &boot.namespaces[primary];
    let recipient = &boot.namespaces[2];
    let sender_slots = if initial {
        [0, 1]
    } else {
        selected_slots(sender, &proofs[primary], time)?
    };
    let recipient_slots = if initial {
        [0, 1]
    } else {
        selected_slots(recipient, &proofs[2], time)?
    };
    let sender_pair = if initial {
        wire(wire(aw::Arrangement::genesis(&sender.enrollment))?.pair(&sender.enrollment))?
    } else {
        selected_pair(sender, &proofs[primary], time)?
    };
    let recipient_pair = if initial {
        wire(wire(aw::Arrangement::genesis(&recipient.enrollment))?.pair(&recipient.enrollment))?
    } else {
        selected_pair(recipient, &proofs[2], time)?
    };
    let mut raw = b"PNDRS17EN\x01".to_vec();
    l::blob(&mut raw, &checked(sender_pair.encode())?)?;
    l::blob(&mut raw, &checked(recipient_pair.encode())?)?;
    for domain in 0..2 {
        enrollment(
            &mut raw,
            &recipient.services[recipient_slots[domain]].catalog,
            recipient.domains[recipient_slots[domain]],
        )?;
        enrollment(
            &mut raw,
            &sender.services[sender_slots[domain]].catalog,
            sender.domains[sender_slots[domain]],
        )?;
    }
    Ok(raw)
}
fn home_enrollment_bytes(boot: &Bootstrap) -> Result<Vec<u8>> {
    let sender = &boot.namespaces[boot.primary];
    let recipient = &boot.namespaces[if boot.primary == 0 && !boot.nam { 1 } else { 2 }];
    let mut raw = b"PNDRS17EN\x01".to_vec();
    for ns in [sender, recipient] {
        let pair = wire(wire(aw::Arrangement::genesis(&ns.enrollment))?.pair(&ns.enrollment))?;
        l::blob(&mut raw, &checked(pair.encode())?)?;
    }
    for domain in 0..2 {
        enrollment(
            &mut raw,
            &recipient.services[domain].catalog,
            recipient.domains[domain],
        )?;
        enrollment(
            &mut raw,
            &sender.services[domain].catalog,
            sender.domains[domain],
        )?;
    }
    Ok(raw)
}
fn funding_base<'a>(raw: &'a [u8]) -> Result<&'a [u8]> {
    if raw.starts_with(b"PNDRS30CF1") {
        Ok(pndr_mailbox::pndr_s28_grant::parse_s30_archive_config(raw)
            .map_err(|_| Error::Denied)?
            .base)
    } else {
        let mut r = l::Cursor::new(raw);
        r.tag(b"PNDRS30BF1")?;
        let base = r.blob(8192)?;
        r.end()?;
        Ok(base)
    }
}
pub(super) fn funding_policy(driver: &Driver, recipient: bool, domain: usize) -> Result<a::Policy> {
    let context = driver.replacement.as_ref().ok_or(Error::Denied)?;
    let index = if recipient {
        2
    } else {
        context.bootstrap.primary
    };
    let ns = &context.bootstrap.namespaces[index];
    let slots = selected_slots(ns, &context.proofs[index], driver.sender.now()?)?;
    let service = &ns.services[slots[domain]];
    l::s30_original_funding_policy(
        funding_base(&ns.configs[slots[domain]])?,
        &service.catalog,
        &service.enrollment,
        &service.read,
    )
}
fn workflow_key_receipt<'a>(
    objects: &'a [p::Receipt],
    completed_key: Option<&p::Id>,
) -> Result<&'a p::Receipt> {
    let mut matches = objects
        .iter()
        .filter(|receipt| completed_key.is_none_or(|digest| receipt.fields().digest == *digest));
    let receipt = matches.next().ok_or(Error::MissingObject)?;
    l::need(matches.next().is_none())?;
    Ok(receipt)
}
pub(super) fn catalog_domain(driver: &Driver, catalog: &c::Enrollment) -> Option<p::Id> {
    let context = driver.replacement.as_ref()?;
    if !context.bootstrap.nam {
        return None;
    }
    context.bootstrap.namespaces.iter().find_map(|ns| {
        ns.services.iter().enumerate().find_map(|(slot, service)| {
            same_catalog_scope_for_domain(&service.catalog, catalog).then_some(ns.domains[slot])
        })
    })
}
fn same_catalog_scope_for_domain(a: &c::Enrollment, b: &c::Enrollment) -> bool {
    a.namespace() == b.namespace()
        && a.pin().service() == b.pin().service()
        && a.pin().public_key() == b.pin().public_key()
}
pub(super) fn is_nam_replacement(driver: &Driver) -> bool {
    driver
        .replacement
        .as_ref()
        .is_some_and(|context| context.bootstrap.nam)
        && driver.sender.work == Path::new(l::PRIVATE_NAM_S09).join("recovery/q/send")
}
pub(super) fn replacement_route_keys(driver: &Driver) -> Result<(Vec<u8>, Vec<u8>)> {
    let (receive, change, _) = workflow_keys(driver, None)?;
    Ok((receive, change))
}
fn replacement_change_key(driver: &Driver) -> Result<Vec<u8>> {
    let context = driver.replacement.as_ref().ok_or(Error::Denied)?;
    let change = l::read(
        &driver
            .sender
            .original
            .parent()
            .ok_or(Error::Denied)?
            .join("change-key-cipher"),
        65536,
    )?
    .to_vec();
    if let Some(keys) = context.bootstrap.route_keys {
        l::need(p::hash(&change, &driver.sender.m) == keys[1])?;
    }
    Ok(change)
}
pub(super) fn native_sender_key_dependency(driver: &Driver) -> Result<Option<(p::Id, u32)>> {
    if !is_nam_replacement(driver) {
        return Ok(None);
    }
    let change = replacement_change_key(driver)?;
    let digest = p::hash(&change, &driver.sender.m);
    l::need(driver.route_sender_key == Some(digest))?;
    Ok(Some((
        digest,
        u32::try_from(change.len()).map_err(|_| Error::Invalid)?,
    )))
}
pub(super) fn workflow_keys(
    driver: &Driver,
    completed_key: Option<&p::Id>,
) -> Result<(Vec<u8>, Vec<u8>, u64)> {
    let context = driver.replacement.as_ref().ok_or(Error::Denied)?;
    let receive_ns = &context.bootstrap.namespaces[2];
    let receive_slots = selected_slots(receive_ns, &context.proofs[2], driver.sender.now()?)?;
    let receive_prefix = catalog(&receive_ns.services[receive_slots[0]])?;
    // Delivery keys remain opaque ciphertext. A fresh recipient has exactly
    // one authenticated object; a completed triplet supplies its exact digest.
    let enrolled_key = context.bootstrap.route_keys.map(|keys| keys[0]);
    if let (Some(expected), Some(actual)) = (enrolled_key.as_ref(), completed_key) {
        l::need(expected == actual)?;
    }
    let receipt = if context.bootstrap.nam {
        s26::canonical_key_receipt(
            &receive_ns.services[receive_slots[0]].endpoint,
            &receive_ns.services[receive_slots[0]].catalog,
            &receive_prefix,
            enrolled_key.ok_or(Error::Denied)?,
            || driver.sender.now(),
            &driver.sender.m,
        )?
    } else {
        workflow_key_receipt(receive_prefix.objects(), completed_key)?.clone()
    };
    let receive = if is_nam_replacement(driver) && driver.active_route == Some([0; 32]) {
        Vec::new()
    } else {
        fetch(&receive_ns.services[receive_slots[0]], &receipt)?
    };
    let change = replacement_change_key(driver)?;
    let origin = funding_policy(driver, false, 0)?.origin()?;
    Ok((receive, change, origin))
}
pub(super) fn checked_stages(
    driver: &Driver,
    sender: &c::VerifiedCatalogPrefix,
    recipient: Option<&c::VerifiedCatalogPrefix>,
    until: u64,
) -> Result<()> {
    let now = driver.sender.now()?;
    for prefix in std::iter::once(sender).chain(recipient) {
        for receipt in prefix.objects() {
            let association = a::Association::from_receipt(receipt);
            l::need(prefix.retained_sets().iter().any(|set| {
                set.current_at(now).is_ok()
                    && set.fields().until >= until
                    && set.fields().members.contains(&association)
            }))?;
        }
    }
    Ok(())
}
fn selected_response(context: &Context) -> Result<Vec<u8>> {
    let mut out = if context.bootstrap.nam {
        b"PNDRS30DISC\x02"
    } else {
        b"PNDRS30DISC\x01"
    }
    .to_vec();
    l::blob(
        &mut out,
        &wire(context.proofs[context.bootstrap.primary].encode())?,
    )?;
    l::blob(&mut out, &context.selected_enrollment)?;
    out.push((context.bootstrap.namespaces.len() - 1) as u8);
    for index in (0..context.bootstrap.namespaces.len()).filter(|i| *i != context.bootstrap.primary)
    {
        l::blob(
            &mut out,
            context.bootstrap.namespaces[index].name.as_bytes(),
        )?;
        l::blob(&mut out, &wire(context.proofs[index].encode())?)?;
    }
    Ok(out)
}

type ObjectMaps = [std::collections::BTreeMap<[u8; 140], Vec<u8>>; 2];
fn historical_member_source(
    epoch: usize,
    slots: [usize; 2],
    statement: &w::Statement,
    origin: usize,
    association: &[u8; 140],
) -> Result<(usize, [u8; 140])> {
    l::need(origin < 2 && statement.closure[origin].members.contains(association))?;
    if epoch != 1 || slots != [1, 2] || origin != 0 {
        return Ok((slots[origin], *association));
    }
    // The authenticated B/C statement already commits both copies' content.
    // B's later receipts need not be aliases in C's migration inventory. Use
    // its unique same-statement C member, then the ordinary signed C->D graph;
    // keep B's original association for the final byte verification below.
    let mut peers = statement.closure[1]
        .members
        .iter()
        .filter(|peer| peer[32..68] == association[32..68]);
    let peer = peers.next().ok_or(Error::MissingObject)?;
    l::need(peers.next().is_none())?;
    Ok((2, *peer))
}

fn verify_historical_member_bytes(association: &[u8; 140], bytes: &[u8]) -> Result<()> {
    l::need(
        bytes.len()
            == u32::from_be_bytes(association[32..36].try_into().map_err(|_| Error::Invalid)?)
                as usize
            && p::hash(bytes, &Metrics::default()).as_slice() == &association[36..68],
    )
}

#[cfg(test)]
mod historical_member_tests {
    use super::*;

    fn association(id: u8, bytes: &[u8]) -> [u8; 140] {
        encode_association(&a::Association {
            object: [id; 32],
            length: bytes.len() as u32,
            digest: p::hash(bytes, &Metrics::default()),
            grant: [id + 20; 32],
            generation: 1,
            request: [id + 40; 32],
        })
    }

    // Reconstruction DATA only: production authenticates the complete proof
    // and each statement's certificate before this member-selection helper.
    #[test]
    fn departed_member_requires_unique_same_statement_peer_and_original_bytes() -> Result<()> {
        let bytes = b"component historical ciphertext";
        let members = [association(1, bytes), association(2, bytes)];
        let statement = w::Statement {
            capacity: w::Capacity::S28LocalV1,
            pair: [3; 32],
            request: [4; 32],
            kind: w::PUBLISH,
            generation: 2,
            session: [5; 32],
            native: w::NativeBinding {
                parent: [6; 32],
                head: [7; 32],
                private_manifest: [8; 32],
                public_record: [9; 32],
                command: [10; 32],
                command_kind: 1,
                archive_digest: [11; 32],
                archive_length: 1,
            },
            intents: members,
            closure: std::array::from_fn(|domain| w::Closure {
                root: members[domain],
                members: vec![members[domain]],
                sets: vec![[domain as u8 + 12; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        checked(statement.encode())?;
        assert_eq!(
            historical_member_source(1, [1, 2], &statement, 0, &members[0])?,
            (2, members[1]),
        );
        verify_historical_member_bytes(&members[0], bytes)?;
        assert!(verify_historical_member_bytes(&members[0], b"wrong ciphertext").is_err());
        assert!(verify_historical_member_bytes(&members[0], &vec![0; bytes.len()]).is_err());
        for (epoch, slots, origin) in [(0, [0, 1], 0), (1, [1, 2], 1), (2, [2, 3], 0)] {
            assert_eq!(
                historical_member_source(epoch, slots, &statement, origin, &members[origin])?,
                (slots[origin], members[origin]),
            );
        }
        let mut missing = statement.clone();
        missing.closure[1].members = vec![association(3, b"different ciphertext")];
        assert!(historical_member_source(1, [1, 2], &missing, 0, &members[0]).is_err());
        let mut ambiguous = statement.clone();
        ambiguous.closure[1].members.push(association(3, bytes));
        assert!(historical_member_source(1, [1, 2], &ambiguous, 0, &members[0]).is_err());
        assert!(
            historical_member_source(1, [1, 2], &statement, 0, &association(4, bytes)).is_err()
        );
        Ok(())
    }
}

fn native_material(
    ns: &Namespace,
    proof: &aw::AnchorProof,
    time: u64,
) -> Result<(Vec<(u8, Vec<u8>)>, u64)> {
    let verified = anchor(ns, proof, time)?;
    if verified.arrangement_generation() == 0 {
        let history = s13::proof_history(&ns.enrollment, proof)?;
        let pair = verified.pair();
        let catalogs = [catalog(&ns.services[0])?, catalog(&ns.services[1])?];
        let mut maps: ObjectMaps = std::array::from_fn(|_| std::collections::BTreeMap::new());
        let mut statements = Vec::new();
        for source in &history {
            l::need(source.pair == *pair)?;
            let committed = certificate(pair, &source.transaction)?;
            statements.push((
                committed.records()[4].fields().revision,
                committed.statement().clone(),
            ));
            for domain in 0..2 {
                for association in &source.transaction.statement.closure[domain].members {
                    if maps[domain].contains_key(association) {
                        continue;
                    }
                    let receipt = catalogs[domain]
                        .objects()
                        .iter()
                        .find(|receipt| {
                            encode_association(&a::Association::from_receipt(receipt))
                                == *association
                        })
                        .ok_or(Error::MissingObject)?;
                    let bytes = fetch(&ns.services[domain], receipt)?;
                    verify_historical_member_bytes(association, &bytes)?;
                    maps[domain].insert(*association, bytes);
                }
            }
        }
        let current = history
            .iter()
            .rev()
            .find(|source| {
                source.native_committed
                    && source.transaction.statement.native == *verified.native_binding()
            })
            .ok_or(Error::MissingObject)?;
        return s26::native_inventory(
            &ns.services[0]
                .endpoint
                .parent()
                .and_then(Path::parent)
                .ok_or(Error::Denied)?
                .join("send"),
            pair,
            &current.transaction.statement,
            &statements,
            &maps,
        );
    }
    if verified.arrangement_generation() == 1 {
        return old_discovery(ns, proof, time).map(|(_, copies, serial)| (copies, serial));
    }
    l::need(verified.arrangement_generation() == aw::MAX_REPLACEMENTS)?;
    let history = s13::proof_history(&ns.enrollment, proof)?;
    s13::archive_bindings_data(&ns.enrollment, proof, w::S28Local::MAX_PUBLICATIONS)?;
    let slots = selected_slots(ns, proof, time)?;
    l::need(slots == [2, 3])?;
    let catalogs = [
        catalog(&ns.services[slots[0]])?,
        catalog(&ns.services[slots[1]])?,
    ];
    let mut needed: [std::collections::BTreeMap<p::Id, p::Receipt>; 2] =
        std::array::from_fn(|_| std::collections::BTreeMap::new());
    let mut bindings: std::collections::BTreeMap<(usize, [u8; 140]), [p::Receipt; 2]> =
        std::collections::BTreeMap::new();
    let mut resolved: std::collections::BTreeMap<(usize, [u8; 140]), [p::Receipt; 2]> =
        std::collections::BTreeMap::new();
    for source in &history {
        certificate(&source.pair, &source.transaction)?;
        let mut source_slots = [0; 2];
        for (origin, slot) in source_slots.iter_mut().enumerate() {
            *slot = ns
                .enrollment
                .domains
                .iter()
                .position(|domain| domain.service == source.pair.domains[origin].service)
                .ok_or(Error::Denied)?;
        }
        for origin in 0..2 {
            for association in &source.transaction.statement.closure[origin].members {
                let (mapped_slot, mapped_association) = historical_member_source(
                    source.epoch,
                    source_slots,
                    &source.transaction.statement,
                    origin,
                    association,
                )?;
                let receipts =
                    if let Some(receipts) = resolved.get(&(mapped_slot, mapped_association)) {
                        receipts.clone()
                    } else {
                        let receipts = [0, 1].map(|domain| {
                            s13::resolved_receipt_data(
                                &ns.enrollment,
                                proof,
                                &[],
                                mapped_slot,
                                &mapped_association,
                                slots[domain],
                                &catalogs[domain],
                                &Metrics::default(),
                            )
                        });
                        let receipts = [receipts[0].clone()?, receipts[1].clone()?];
                        resolved.insert((mapped_slot, mapped_association), receipts.clone());
                        receipts
                    };
                for domain in 0..2 {
                    let receipt = &receipts[domain];
                    if let Some(previous) =
                        needed[domain].insert(receipt.fields().object, receipt.clone())
                    {
                        l::need(previous.bytes() == receipt.bytes())?;
                    }
                }
                bindings.insert((origin, *association), receipts);
            }
        }
    }
    let mut copies: [std::collections::BTreeMap<p::Id, Vec<u8>>; 2] =
        std::array::from_fn(|_| std::collections::BTreeMap::new());
    for domain in 0..2 {
        let receipts = needed[domain].values().collect::<Vec<_>>();
        let members = receipts
            .iter()
            .map(|receipt| a::Association::from_receipt(receipt))
            .collect::<Vec<_>>();
        let mut first = 0;
        while first < receipts.len() {
            let end = evidence_member_batch_end(&members, first, true);
            let bytes = fetch_live_batch(&ns.services[slots[domain]], &receipts[first..end])?;
            for (receipt, bytes) in receipts[first..end].iter().zip(bytes) {
                copies[domain].insert(receipt.fields().object, bytes);
            }
            first = end;
        }
    }
    let mut maps: ObjectMaps = std::array::from_fn(|_| std::collections::BTreeMap::new());
    for ((origin, association), receipts) in bindings {
        let left = copies[0]
            .get(&receipts[0].fields().object)
            .ok_or(Error::MissingObject)?;
        let right = copies[1]
            .get(&receipts[1].fields().object)
            .ok_or(Error::MissingObject)?;
        l::need(left == right)?;
        verify_historical_member_bytes(&association, left)?;
        if let Some(previous) = maps[origin].insert(association, left.clone()) {
            l::need(previous == *left)?;
        }
    }
    let current = history
        .iter()
        .rev()
        .find(|source| {
            source.native_committed
                && source.transaction.statement.native == *verified.native_binding()
        })
        .ok_or(Error::MissingObject)?;
    s26::native_inventory_history(
        &ns.services[0]
            .endpoint
            .parent()
            .and_then(Path::parent)
            .ok_or(Error::Denied)?
            .join("send"),
        &current.transaction.statement,
        &history,
        &maps,
    )
}
fn old_discovery(
    ns: &Namespace,
    proof: &aw::AnchorProof,
    time: u64,
) -> Result<(Vec<u8>, Vec<(u8, Vec<u8>)>, u64)> {
    let pair = wire(wire(aw::Arrangement::genesis(&ns.enrollment))?.pair(&ns.enrollment))?;
    let verified = anchor(ns, proof, time)?;
    l::need(verified.arrangement_generation() == 1)?;
    let slots = selected_slots(ns, proof, time)?;
    let catalogs = [
        catalog(&ns.services[slots[0]])?,
        catalog(&ns.services[slots[1]])?,
    ];
    let transition = proof
        .epochs
        .first()
        .and_then(|e| e.transition.as_ref())
        .ok_or(Error::Denied)?;
    let mut maps: ObjectMaps = std::array::from_fn(|_| std::collections::BTreeMap::new());
    // Every original association originates in the signed complete inventory.
    // Both current providers must independently read back the exact ciphertext;
    // one cached or mapped copy is never counted twice.
    for item in &transition.inventory.items {
        if !matches!(item.kind, aw::OBJECT | aw::ASSOCIATION) {
            continue;
        }
        let raw = &item.association;
        let origin = ns
            .enrollment
            .domains
            .iter()
            .position(|d| raw[42..74] == d.service)
            .ok_or(Error::Denied)?;
        if origin > 1 {
            continue;
        }
        let object = raw[170..202].try_into().map_err(|_| Error::Invalid)?;
        let original = p::Receipt::verify(
            raw,
            ns.services[origin].catalog.pin(),
            &ns.enrollment.namespaces[origin],
            &object,
            &Metrics::default(),
        )?;
        let mut values = Vec::new();
        for domain in 0..2 {
            let matching: Vec<_> = catalogs[domain]
                .objects()
                .iter()
                .filter(|receipt| {
                    receipt.fields().digest == original.fields().digest
                        && receipt.fields().length == original.fields().length
                })
                .collect();
            l::need(matching.len() == 1)?;
            let bytes = fetch(&ns.services[slots[domain]], matching[0])?;
            original.verify_bytes(&bytes, &Metrics::default())?;
            values.push(bytes);
        }
        l::need(values[0] == values[1])?;
        let association = encode_association(&a::Association::from_receipt(&original));
        l::need(maps[origin].insert(association, values.remove(0)).is_none())?;
    }
    let mut transactions = Vec::new();
    let mut statements = Vec::new();
    for history in &proof.epochs[0].history {
        let statement = checked(w::Statement::parse_for_capacity(
            &history.statement,
            pair.capacity,
        ))?;
        let records = history
            .records
            .iter()
            .map(|r| checked(w::Record::parse(r, &pair)))
            .collect::<Result<Vec<_>>>()?;
        let transaction = v::Transaction { statement, records };
        let committed = certificate(&pair, &transaction)?;
        for domain in 0..2 {
            for member in &transaction.statement.closure[domain].members {
                maps[domain].get(member).ok_or(Error::MissingObject)?;
            }
        }
        statements.push((
            committed.records()[4].fields().revision,
            committed.statement().clone(),
        ));
        transactions.push(transaction);
    }
    let current = transactions
        .iter()
        .rev()
        .find(|t| {
            t.statement.native.head == verified.native_binding().head
                && t.statement.native.archive_digest == verified.native_binding().archive_digest
        })
        .ok_or(Error::MissingObject)?;
    l::need(current.statement.native == *verified.native_binding())?;
    let (copies, serial) = s26::native_inventory(
        &ns.services[0]
            .endpoint
            .parent()
            .and_then(Path::parent)
            .ok_or(Error::Denied)?
            .join("send"),
        &pair,
        &current.statement,
        &statements,
        &maps,
    )?;
    let mut out =
        s19::discovery_response_prefix(pair.capacity, &current.encode()?, transactions.len())?;
    for transaction in transactions {
        l::blob(&mut out, &transaction.encode()?)?;
    }
    for map in maps {
        out.extend((map.len() as u16).to_be_bytes());
        for (association, bytes) in map {
            out.extend(association);
            l::blob(&mut out, &bytes)?;
        }
    }
    Ok((out, copies, serial))
}
fn selected_discovery(driver: &Driver) -> Result<Vec<u8>> {
    l::need(is_nam_replacement(driver))?;
    let context = driver.replacement.as_ref().ok_or(Error::Denied)?;
    let ns = &context.bootstrap.namespaces[context.bootstrap.primary];
    let slots = selected_slots(
        ns,
        &context.proofs[context.bootstrap.primary],
        driver.sender.now()?,
    )?;
    let mut stage = EnrollmentStage {
        phase: "SELECTED_HISTORY",
        scope: 0,
        slot: 4,
    };
    let proof = discovered_at(
        ns,
        Some(if slots.contains(&0) { 1 } else { 0 }),
        driver.sender.now()?,
        &mut stage,
    )?;
    l::need(selected_pair(ns, &proof, driver.sender.now()?)? == driver.sender.pair)?;
    let current = driver.sender.current()?;
    certificate(&driver.sender.pair, &current)?;
    let history = s13::proof_history(&ns.enrollment, &proof)?;
    let transactions = history
        .into_iter()
        .filter(|source| source.pair == driver.sender.pair)
        .map(|source| source.transaction)
        .collect::<Vec<_>>();
    l::need(transactions.last().ok_or(Error::MissingObject)?.encode()? == current.encode()?)?;
    let mut maps: ObjectMaps = std::array::from_fn(|_| std::collections::BTreeMap::new());
    for domain in 0..2 {
        let prefix = driver.sender.catalog(domain)?;
        for transaction in &transactions {
            certificate(&driver.sender.pair, transaction)?;
            for member in &transaction.statement.closure[domain].members {
                if maps[domain].contains_key(member) {
                    continue;
                }
                let receipt = prefix
                    .objects()
                    .iter()
                    .find(|receipt| {
                        encode_association(&a::Association::from_receipt(receipt)) == *member
                    })
                    .ok_or(Error::MissingObject)?;
                let bytes = fetch(&driver.sender.services[domain], receipt)?;
                verify_historical_member_bytes(member, &bytes)?;
                maps[domain].insert(*member, bytes);
            }
        }
    }
    let mut out = s19::discovery_response_prefix(
        driver.sender.pair.capacity,
        &current.encode()?,
        transactions.len(),
    )?;
    for transaction in transactions {
        l::blob(&mut out, &transaction.encode()?)?;
    }
    for map in maps {
        out.extend((map.len() as u16).to_be_bytes());
        for (member, bytes) in map {
            out.extend(member);
            l::blob(&mut out, &bytes)?;
        }
    }
    Ok(out)
}

fn delivery_service(service: &Service) -> Result<delivery::DeliveryService> {
    let put = service.puts.first().ok_or(Error::Denied)?.clone();
    let stage = service
        .funded
        .iter()
        .find(|p| p.fields().right == 1 && p.fields().grant == put.grant().id)
        .ok_or(Error::Denied)?
        .clone();
    let sponsor = service
        .funded
        .iter()
        .find(|p| p.fields().right == 2 && p.fields().stage == put.grant().id)
        .ok_or(Error::Denied)?
        .clone();
    Ok(delivery::DeliveryService {
        endpoint: service.endpoint.clone(),
        catalog: service.catalog.clone(),
        put,
        stage,
        sponsor,
    })
}
fn upload_inventory(driver: &mut Driver, recipient_key: Option<p::Id>) -> Result<()> {
    let time = driver.sender.now()?;
    let mut uploads: [Upload; 4] = std::array::from_fn(|_| Upload {
        members: Vec::new(),
        sets: Vec::new(),
        receipts: Vec::new(),
    });
    for domain in 0..2 {
        uploads[domain * 2 + 1] = s19::discovered_upload(
            &driver.sender.catalog(domain)?,
            driver.sender.services[domain].catalog.pin(),
            time,
        )?;
        let prefix = driver.recipient.catalog(domain)?;
        uploads[domain * 2] = if let Some(digest) = recipient_key {
            s26::canonical_key_inventory(
                &driver.recipient.services[domain].endpoint,
                &driver.recipient.services[domain].catalog,
                &prefix,
                digest,
                || driver.sender.now(),
                &driver.recipient.m,
            )?
        } else {
            s19::discovered_upload(
                &prefix,
                driver.recipient.services[domain].catalog.pin(),
                time,
            )?
        };
    }
    driver.upload = Some(uploads);
    Ok(())
}
fn reopen_native_prefix(driver: &mut Driver) -> Result<()> {
    let mut latest: Option<(u64, PathBuf)> = None;
    for entry in std::fs::read_dir(&driver.sender.work).map_err(|_| Error::StorageUnavailable)? {
        let entry = entry.map_err(|_| Error::StorageUnavailable)?;
        let name = entry.file_name();
        let Some(suffix) = name.to_str().and_then(|name| name.strip_prefix("native-")) else {
            continue;
        };
        let serial = suffix.parse::<u64>().map_err(|_| Error::Denied)?;
        l::need(
            serial > 0
                && serial <= w::S28Local::MAX_PUBLICATIONS as u64
                && suffix == serial.to_string(),
        )?;
        if latest
            .as_ref()
            .is_none_or(|(previous, _)| serial > *previous)
        {
            latest = Some((serial, entry.path()));
        }
    }
    if let Some((serial, dir)) = latest {
        let binding = checked(w::NativeBinding::parse(&l::read(
            &dir.join("native-binding"),
            201,
        )?))?;
        let descriptor = l::read(&dir.join("descriptor"), 24576)?;
        let archive = l::read(
            &dir.join("archive"),
            current_local::raw_limit(driver.sender.pair.capacity),
        )?;
        // The existing enumerator authenticates every committed operation and
        // reopens its sealed bytes, tickets, receipts and protection before
        // advancing the counter. Any pending operation keeps its exact binding.
        l::need(driver.native_operation_serial(&binding, &descriptor, &archive)? == serial)?;
    }
    Ok(())
}
fn fence(driver: &mut Driver, body: &[u8]) -> Result<Vec<u8>> {
    let context = driver.replacement.as_ref().ok_or(Error::Denied)?;
    let recipient_key = context.bootstrap.route_keys.map(|keys| keys[0]);
    let ns = &context.bootstrap.namespaces[context.bootstrap.primary];
    let verified = anchor(
        ns,
        &context.proofs[context.bootstrap.primary],
        driver.sender.now()?,
    )?;
    let mut expected_context = verified.native_binding().encode().to_vec();
    expected_context.extend(verified.arrangement_identity());
    expected_context.extend(verified.writer_generation().to_be_bytes());
    expected_context.extend(verified.session());
    expected_context.extend(verified.publication());
    l::need(expected_context == body)?;
    let dir = driver.sender.work.join("fence");
    driver.sender.private_dir(&dir)?;
    let statement_path = dir.join("statement");
    let statement = if statement_path.exists() {
        checked(w::Statement::parse_for_capacity(
            &l::read(&statement_path, driver.sender.pair.capacity.max_statement())?,
            driver.sender.pair.capacity,
        ))?
    } else {
        upload_inventory(driver, recipient_key)?;
        let uploads = driver.upload.as_ref().ok_or(Error::Denied)?;
        let mut closure = Vec::new();
        let mut expected = [[0; 112]; 2];
        for domain in 0..2 {
            let upload = &uploads[domain * 2 + 1];
            l::need(!upload.members.is_empty())?;
            let mut sets = upload.sets.clone();
            let proposal = driver.sender.proposed_set(
                &dir,
                domain,
                0,
                2,
                vec![control_bytes(driver.sender.pair.capacity) as u32],
            )?;
            let mut reference = [0; 64];
            reference[..32].copy_from_slice(&proposal.0);
            reference[32..].copy_from_slice(&proposal.1);
            sets.push(reference);
            let members: Vec<_> = upload.members.iter().map(encode_association).collect();
            closure.push(w::Closure {
                root: members[0],
                members,
                sets,
            });
            let service = &driver.sender.services[domain];
            let initial = if verified.arrangement_generation() == 2 {
                let query = l::random()?;
                let response = l::exchange(
                    &service.endpoint,
                    &j::request(j::OBSERVE, &service.read, query, &[])?,
                    j::MAX_WIRE,
                )?;
                j::Observation::verify(
                    j::response_body(&response, j::OBSERVE, &query)?,
                    &service.enrollment,
                    &query,
                    None,
                    &driver.sender.m,
                )?
                .expected()
            } else {
                service.enrollment.initial(&driver.sender.m)
            };
            let mut raw = initial.revision.to_be_bytes().to_vec();
            raw.extend(initial.cut);
            raw.extend(initial.selected);
            raw.extend(initial.generation.to_be_bytes());
            raw.extend(initial.session);
            expected[domain] = raw.try_into().map_err(|_| Error::Invalid)?;
        }
        let mut native = verified.native_binding().clone();
        native.parent = native.head;
        let statement = w::Statement {
            capacity: driver.sender.pair.capacity,
            pair: checked(driver.sender.pair.identity())?,
            request: driver.sender.id(&dir.join("publication-request"))?,
            kind: w::FENCE,
            generation: verified.writer_generation(),
            session: verified.session(),
            native,
            intents: [[0; 140]; 2],
            closure: closure.try_into().map_err(|_| Error::Invalid)?,
            expected,
            next_session: driver.sender.id(&dir.join("next-session"))?,
            next_grants: [
                driver.sender.id(&dir.join("next-grant-0"))?,
                driver.sender.id(&dir.join("next-grant-1"))?,
            ],
        };
        let intent = checked(checked(w::Intent::new(statement.clone()))?.encode())?;
        driver.sender.stable(&dir.join("intent"), &intent)?;
        driver.invoke_owner(&dir, 4, &[&dir.join("intent"), &dir.join("control")])?;
        driver.invoke_owner(&dir, 5, &[&dir.join("control"), &dir.join("roundtrip")])?;
        l::need(
            l::read(
                &dir.join("roundtrip"),
                driver.sender.pair.capacity.max_statement(),
            )?
            .as_slice()
                == intent,
        )?;
        driver.draft = Some(statement);
        let control = l::read(
            &dir.join("control"),
            control_bytes(driver.sender.pair.capacity) as usize,
        )?;
        let raw = driver.commit(&control)?;
        let transaction = v::Transaction::parse(&raw, &driver.sender.pair)?;
        transaction.statement
    };
    l::need(statement.kind == w::FENCE && statement.native.head == verified.native_binding().head)?;
    let transaction = driver.sender.reconcile(&statement, false)?;
    let committed = certificate(&driver.sender.pair, &transaction)?;
    driver.sender.install_writer(&committed)?;
    driver
        .sender
        .stable(&dir.join("committed"), &transaction.encode()?)?;
    retain_writer_context(driver, &committed)?;
    upload_inventory(driver, recipient_key)?;
    transaction.encode()
}
fn retain_writer_context(driver: &Driver, committed: &w::Committed) -> Result<()> {
    let mut bytes = committed
        .statement()
        .generation
        .checked_add(1)
        .ok_or(Error::Busy)?
        .to_be_bytes()
        .to_vec();
    bytes.extend(committed.statement().next_session);
    s26::stable(
        &driver
            .sender
            .work
            .parent()
            .ok_or(Error::Denied)?
            .join("writer-context"),
        &bytes,
    )
}
pub(super) fn handle(driver: &mut Driver, op: u8, body: &[u8]) -> Result<Vec<u8>> {
    match op {
        44 if is_nam_replacement(driver) => {
            l::need(body.is_empty())?;
            selected_discovery(driver)
        }
        36 => {
            let mut r = l::Cursor::new(body);
            let original = r.path()?;
            let backend = r.path()?;
            let kit = r.path()?;
            r.end()?;
            let context = driver.replacement.as_ref().ok_or(Error::Denied)?;
            l::need(
                l::read(&original, 160)?.as_slice() == driver.sender.pair.original
                    && l::read(&kit, 16384)?.as_slice() == context.bootstrap.home.as_slice(),
            )?;
            driver.sender.original = original;
            driver.owner_backend = backend;
            // The subsequent immutable control opening is the same genuine
            // original factor check used by ordinary discovery and restore.
            let ns = &context.bootstrap.namespaces[context.bootstrap.primary];
            let slots = selected_slots(
                ns,
                &context.proofs[context.bootstrap.primary],
                driver.sender.now()?,
            )?;
            let prefix = catalog(&ns.services[slots[0]])?;
            let mut cipher = None;
            for receipt in prefix.objects() {
                let bytes = fetch(&ns.services[slots[0]], receipt)?;
                if current_local::control_cipher(w::Capacity::S28LocalV1, &bytes) {
                    cipher = Some(bytes);
                    break;
                }
            }
            let dir = driver
                .sender
                .work
                .join(format!("rebind-{}", hex_id(&l::random()?)));
            driver.sender.private_dir(&dir)?;
            driver
                .sender
                .stable(&dir.join("control"), &cipher.ok_or(Error::MissingObject)?)?;
            driver.invoke_owner(&dir, 5, &[&dir.join("control"), &dir.join("intent")])?;
            checked(w::Intent::parse_for_capacity(
                &l::read(&dir.join("intent"), w::Capacity::S28LocalV1.max_statement())?,
                w::Capacity::S28LocalV1,
            ))?;
            Ok(b"PNDRS26REBIND\x01".to_vec())
        }
        40 | 42 => {
            l::need(body.is_empty())?;
            let context = driver.replacement.as_ref().ok_or(Error::Denied)?;
            let mut out = selected_response(context)?;
            if op == 40 {
                l::need(
                    anchor(
                        &context.bootstrap.namespaces[context.bootstrap.primary],
                        &context.proofs[context.bootstrap.primary],
                        driver.sender.now()?,
                    )?
                    .arrangement_generation()
                        == 1,
                )?;
                // Fresh challenged readback on each restore request preserves
                // detectable missing-dependency refusal through the real path.
                let (mut discovery, _, _) = old_discovery(
                    &context.bootstrap.namespaces[context.bootstrap.primary],
                    &context.proofs[context.bootstrap.primary],
                    driver.sender.now()?,
                )?;
                let run = l::current_local_root(&driver.sender.work).ok_or(Error::Denied)?;
                if run
                    == Path::new(
                        "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S30/check-r2-01",
                    )
                    && run.join("missing-critical-dependency").exists()
                {
                    discovery = omit_critical_dependency(
                        &discovery,
                        &context.bootstrap.namespaces[context.bootstrap.primary],
                        &run,
                    )?;
                }
                l::blob(&mut out, &discovery)?;
            }
            Ok(out)
        }
        41 => fence(driver, body),
        43 => {
            l::need(body.is_empty())?;
            let context = driver.replacement.as_ref().ok_or(Error::Denied)?;
            let time = driver.sender.now()?;
            for (index, ns) in context.bootstrap.namespaces.iter().enumerate() {
                let slots = selected_slots(ns, &context.proofs[index], time)?;
                let mut copies = Vec::new();
                for slot in slots {
                    let prefix = catalog(&ns.services[slot])?;
                    let mut objects = Vec::new();
                    for receipt in prefix.objects() {
                        let association = a::Association::from_receipt(receipt);
                        l::need(prefix.retained_sets().iter().any(|set| {
                            set.current_at(time).is_ok()
                                && set.fields().until >= ns.enrollment.retention_until
                                && set.fields().members.contains(&association)
                        }))?;
                        objects.push(fetch(&ns.services[slot], receipt)?);
                    }
                    objects.sort();
                    copies.push(objects);
                }
                l::need(copies[0] == copies[1])?;
                if matches!(ns.name.as_str(), "q/s" | "r/s" | "p/s") {
                    native_material(ns, &context.proofs[index], time)?;
                }
            }
            Ok(b"PNDRS30ALLCOPIES\x01".to_vec())
        }
        32 => {
            l::need(body.is_empty())?;
            let context = driver.replacement.as_ref().ok_or(Error::Denied)?;
            l::need(
                anchor(
                    &context.bootstrap.namespaces[context.bootstrap.primary],
                    &context.proofs[context.bootstrap.primary],
                    driver.sender.now()?,
                )?
                .arrangement_generation()
                    == 1,
            )?;
            let (discovery, _, _) = old_discovery(
                &context.bootstrap.namespaces[context.bootstrap.primary],
                &context.proofs[context.bootstrap.primary],
                driver.sender.now()?,
            )?;
            Ok(discovery)
        }
        _ => Err(Error::Denied),
    }
}
fn omit_critical_dependency(raw: &[u8], ns: &Namespace, run: &Path) -> Result<Vec<u8>> {
    let pair = wire(wire(aw::Arrangement::genesis(&ns.enrollment))?.pair(&ns.enrollment))?;
    let mut r = l::Cursor::new(raw);
    r.tag(b"PNDRS19RD\x03")?;
    l::need(r.array::<32>()? == pair.capacity.identity())?;
    let current_raw = r.blob(pair.capacity.max_body())?;
    let current = v::Transaction::parse(current_raw, &pair)?;
    certificate(&pair, &current)?;
    let mut wanted = [[0; 140]; 2];
    for domain in 0..2 {
        let closure = &current.statement.closure[domain];
        let root = closure
            .members
            .iter()
            .position(|a| a == &closure.root)
            .ok_or(Error::MissingObject)?;
        wanted[domain] = *closure.members.get(root + 1).ok_or(Error::MissingObject)?;
    }
    let count = usize::from(u16::from_be_bytes(r.array()?));
    let mut out = s19::discovery_response_prefix(pair.capacity, current_raw, count)?;
    for _ in 0..count {
        l::blob(&mut out, r.blob(pair.capacity.max_body())?)?;
    }
    let mut omitted = Vec::new();
    for domain in 0..2 {
        let count = u16::from_be_bytes(r.array()?) as usize;
        let mut objects = Vec::new();
        let mut found = false;
        for _ in 0..count {
            let association = r.array::<140>()?;
            let bytes = r.blob(pair.capacity.max_object())?;
            if association == wanted[domain] {
                l::need(!found && !bytes.starts_with(b"PNDRS12R"))?;
                found = true;
                omitted.extend(association);
                omitted.extend(p::hash(bytes, &Metrics::default()));
            } else {
                objects.push((association, bytes));
            }
        }
        l::need(found)?;
        out.extend((objects.len() as u16).to_be_bytes());
        for (association, bytes) in objects {
            out.extend(association);
            l::blob(&mut out, bytes)?;
        }
    }
    r.end()?;
    let fault_output = run.join("recovery/q/fault-output");
    s26::directory(&fault_output)?;
    s26::stable(
        &fault_output.join("missing-critical-dependency-associations"),
        &omitted,
    )?;
    Ok(out)
}

fn nam_selected_peer_retention(work: &Path, namespace: &str, loss_plan: bool) -> bool {
    loss_plan && work == Path::new(l::PRIVATE_NAM_S09).join("p/send") && namespace == "q/r"
}
fn checked_peer_retention_slots(
    ns: &Namespace,
    retained: &aw::AnchorProof,
    current: &aw::AnchorProof,
    time: u64,
) -> Result<[usize; 2]> {
    let floor = anchor(ns, retained, time)?;
    let live = anchor(ns, current, time)?;
    l::need(
        ns.name == "q/r"
            && floor.arrangement_generation() == 1
            && live.arrangement_generation() == 1
            && floor.arrangement_identity() == live.arrangement_identity()
            && floor.pair() == live.pair()
            && floor.original() == &ns.enrollment.original
            && live.original() == &ns.enrollment.original,
    )?;
    for (domain, position) in floor.floors().iter().enumerate() {
        l::need(live.covers_position(
            floor.arrangement_identity(),
            floor.arrangement_generation(),
            domain as u8,
            position.revision,
            position.cut,
        ))?;
    }
    let slots = selected_slots(ns, current, time)?;
    l::need(slots == [1, 2])?;
    Ok(slots)
}
fn peer_retention_slots(driver: &Driver, ns: &Namespace, run: &Path) -> Result<[usize; 2]> {
    // This existing plan is created only by the managed copy-0 loss launch,
    // after pre-loss K/I/M. It selects unavailable transports, not authority.
    // Once present, missing or stale signed selection refuses without ever
    // inspecting or connecting to the failed original copy.
    let loss = run.join("recovery-provider-arrangement-0-plan");
    if !nam_selected_peer_retention(&driver.sender.work, &ns.name, true)
        || !loss.try_exists().map_err(|_| Error::StorageUnavailable)?
    {
        return Ok([0, 1]);
    }
    let original_pair = wire(wire(aw::Arrangement::genesis(&ns.enrollment))?.pair(&ns.enrollment))?;
    l::need(driver.recipient.pair == original_pair)?;
    let raw = l::read(&loss, 4096)?;
    let mut r = l::Cursor::new(&raw);
    r.tag(PLAN)?;
    l::need(
        r.byte()? == 3
            && r.path()? == run
            && r.path()? == run.join("clock")
            && r.path()? == run.join("q/original-replacement-bootstrap")
            && r.byte()? == 0,
    )?;
    r.end()?;
    let time = driver.sender.now()?;
    let retained = wire(aw::AnchorProof::parse(&l::read(
        &run.join("recovery/q/selected-q-r"),
        aw::MAX_PROOF_BYTES,
    )?))?;
    // This qualified continuation uses B/C. D is an unactivated standby and
    // legitimately has no selection proof; it cannot attest this live pair.
    // The signed selection below independently requires this exact B/C epoch.
    let directory = current_directory_at(ns, time, [1, 2]).inspect_err(|error| {
        eprintln!("S30_PEER_RETENTION stage=CURRENT_DIRECTORY class={error:?}");
    })?;
    let retained = proof_with_directory(ns, &retained, &directory, time)?;
    let mut stage = EnrollmentStage {
        phase: "PEER_RETENTION",
        scope: 1,
        slot: 4,
    };
    let current = discovered_at(ns, Some(0), time, &mut stage).inspect_err(|error| {
        eprintln!("S30_PEER_RETENTION stage=CURRENT_SELECTION class={error:?}");
    })?;
    l::need(current.directory == directory)?;
    checked_peer_retention_slots(ns, &retained, &current, time).inspect_err(|error| {
        eprintln!("S30_PEER_RETENTION stage=ANCHOR_JOIN class={error:?}");
    })
}
/// Preserve complete peer associations on the authenticated current pair.
/// Before loss, both original actors supply these aliases; the exact NAM
/// healthy-owner continuation follows Bob's already-completed replacement.
pub(super) fn retain_live_associations(driver: &Driver) -> Result<()> {
    let Some(run) = l::current_local_root(&driver.sender.work) else {
        return Ok(());
    };
    if !is_root(&run) || driver.replacement.is_some() {
        return Ok(());
    }
    let path = run.join("q/original-replacement-bootstrap");
    if !path.exists() {
        return Ok(());
    }
    let boot = parse_bootstrap(&l::read(&path, BOOT_LIMIT)?, driver.sender.now()?)?;
    l::need(boot.nam == nam_root(&run))?;
    // Complete terminal DATA must survive the original decision coordinator.
    // Deliver its authentic settlement while the original sender is present;
    // this neither fabricates a decision nor takes a new financial action.
    let current = driver.sender.current()?;
    certificate(&driver.sender.pair, &current)?;
    l::need(
        driver
            .sender
            .call(
                1,
                v::RETAIN_TERMINAL,
                &driver.sender.services[1].recovery,
                checked(current.statement.identity())?,
                &current.encode()?,
            )?
            .is_empty(),
    )?;
    for ns in &boot.namespaces {
        // Alice keeps both original copies and her own live credentials.
        // Bob's original bootstrap deliberately grants no maintenance right
        // over those healthy namespaces; only Bob's lost-copy scopes need
        // cross-copy aliases for replacement.
        if boot.nam && !nam_migratable(&ns.name) {
            continue;
        }
        let relevant = driver
            .sender
            .services
            .iter()
            .any(|s| s.enrollment.namespace == ns.enrollment.namespaces[0])
            || (driver.active_route != Some([0; 32])
                && driver
                    .recipient
                    .services
                    .iter()
                    .any(|s| *s.catalog.namespace() == ns.enrollment.namespaces[0]));
        if !relevant {
            continue;
        }
        let slots = peer_retention_slots(driver, ns, &run)?;
        let a = catalog(&ns.services[slots[0]])?;
        let b = catalog(&ns.services[slots[1]])?;
        let all_peers = clients(ns, true);
        let peers = [&all_peers[slots[0]], &all_peers[slots[1]]];
        let mut contents = std::collections::BTreeSet::new();
        let mut retained = std::collections::BTreeSet::new();
        let mut pairs = Vec::new();
        let mut aliases: [Vec<&p::Receipt>; 2] = [Vec::new(), Vec::new()];
        for (origin, prefix) in [&a, &b].into_iter().enumerate() {
            for receipt in prefix.objects() {
                let content = (receipt.fields().digest, receipt.fields().length);
                // This invocation still challenges both catalogs and reads both
                // copies; paired receipts need the same readback only once.
                if contents.insert(content) {
                    let left = a
                        .objects()
                        .iter()
                        .find(|r| (r.fields().digest, r.fields().length) == content)
                        .ok_or(Error::MissingObject)?;
                    let right = b
                        .objects()
                        .iter()
                        .find(|r| (r.fields().digest, r.fields().length) == content)
                        .ok_or(Error::MissingObject)?;
                    pairs.push([left, right]);
                }
                if retained.insert(receipt.bytes().to_vec()) {
                    aliases[1 - origin].push(receipt);
                }
            }
        }
        let members = pairs
            .iter()
            .map(|pair| a::Association::from_receipt(pair[0]))
            .collect::<Vec<_>>();
        let mut first = 0;
        while first < pairs.len() {
            // Use the same pre-dispatch S28 count/response-size selection as
            // ordinary evidence. A failed batch never falls back to GET.
            let end = evidence_member_batch_end(&members, first, true);
            let left = pairs[first..end]
                .iter()
                .map(|pair| pair[0])
                .collect::<Vec<_>>();
            let right = pairs[first..end]
                .iter()
                .map(|pair| pair[1])
                .collect::<Vec<_>>();
            let left_bytes = fetch_live_batch(&ns.services[slots[0]], &left)?;
            let right_bytes = fetch_live_batch(&ns.services[slots[1]], &right)?;
            l::need(left_bytes == right_bytes)?;
            first = end;
        }
        for (peer, receipts) in aliases.iter().enumerate() {
            if receipts.is_empty() {
                continue;
            }
            l::need(receipts.len() <= m::RETAIN_ASSOCIATIONS_MAX_COUNT)?;
            let mut body = (receipts.len() as u16).to_be_bytes().to_vec();
            for receipt in receipts {
                l::blob(&mut body, receipt.bytes())?;
            }
            // Its origin already retains this exact receipt in O/I/R,
            // which migration inventories emit as the local OBJECT.
            l::need(peers[peer].call(m::RETAIN_ASSOCIATIONS, &body)?.is_empty())?;
        }
    }
    Ok(())
}

struct Providers {
    child: Option<Child>,
}
impl Providers {
    fn start(root: &Path, work: &Path, bootstrap: &Path, clock: &Path, absent: u8) -> Result<Self> {
        let mut raw = PLAN.to_vec();
        raw.push(3);
        path_blob(&mut raw, root)?;
        path_blob(&mut raw, clock)?;
        path_blob(&mut raw, bootstrap)?;
        raw.push(absent);
        let plan = work.join("provider.plan");
        s26::stable(&plan, &raw)?;
        let capture = |suffix: &str| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(work.join(format!("provider-{}.{suffix}", hex_id(&l::random()?))))
                .map_err(|_| Error::StorageUnavailable)
        };
        let child = Command::new(std::env::current_exe().map_err(|_| Error::StorageUnavailable)?)
            .arg("--s30-provider")
            .arg(plan)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(capture("stdout")?)
            .stderr(capture("stderr")?)
            .spawn()
            .map_err(|_| Error::StorageUnavailable)?;
        Ok(Self { child: Some(child) })
    }
    fn check(&mut self) -> Result<()> {
        l::need(
            self.child
                .as_mut()
                .ok_or(Error::Denied)?
                .try_wait()
                .map_err(|_| Error::StorageUnavailable)?
                .is_none(),
        )
    }
    fn finish(&mut self) -> Result<()> {
        if let Some(mut child) = self.child.take() {
            unsafe {
                libc::kill(child.id() as i32, libc::SIGTERM);
            }
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                if let Some(status) = child.try_wait().map_err(|_| Error::StorageUnavailable)? {
                    return l::need(status.success());
                }
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(Error::Busy);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
        }
        Ok(())
    }
}
impl Drop for Providers {
    fn drop(&mut self) {
        if self.finish().is_err() {
            eprintln!("S30_PROVIDER_CLOSE_FAILED");
        }
    }
}
fn serve_providers(root_path: &Path, clock: &Path, bootstrap: &Path, absent: u8) -> Result<()> {
    root(root_path)?;
    l::need(absent < 2 || (nam_root(root_path) && absent == 2))?;
    let boot = parse_bootstrap_historical(&l::read(bootstrap, BOOT_LIMIT)?)?;
    l::need(boot.nam == nam_root(root_path))?;
    let mut nodes = Vec::new();
    for ns in &boot.namespaces {
        for slot in 0..4 {
            if absent < 2 && slot == absent as usize && (!boot.nam || nam_migratable(&ns.name)) {
                continue;
            }
            let path = ns.services[slot].endpoint.parent().ok_or(Error::Denied)?;
            l::need(
                path.starts_with(root_path) && path.join("m.sock") == ns.services[slot].endpoint,
            )?;
            s26::stale_socket(&ns.services[slot].endpoint)?;
            nodes.push(Node::open_with_clock(
                path,
                Arc::new(Metrics::default()),
                Arc::new(l::LogicalClock(clock.to_owned())),
            )?);
        }
    }
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let flag = Arc::new(AtomicBool::new(false));
    let mut threads = Vec::new();
    for node in nodes {
        let flag = flag.clone();
        threads.push(std::thread::spawn(move || {
            node.serve_current_s28_batches(flag)
        }));
    }
    while !STOP.load(Ordering::SeqCst) && threads.iter().all(|t| !t.is_finished()) {
        std::thread::sleep(Duration::from_millis(20));
    }
    flag.store(true, Ordering::SeqCst);
    let mut success = true;
    for thread in threads {
        success &= matches!(thread.join(), Ok(Ok(())));
    }
    l::need(success)
}
fn recover(r: &mut l::Cursor<'_>, reuse_providers: bool, second: bool) -> Result<()> {
    let mut stage = EnrollmentStage {
        phase: "INPUTS",
        scope: NAMES.len(),
        slot: 4,
    };
    recover_at(r, reuse_providers, second, &mut stage).inspect_err(|error| {
        eprintln!(
            "S30_RECOVERY_FAIL stage={} scope={} slot={} class={}",
            stage.phase, stage.scope, stage.slot, *error as u8
        )
    })
}
fn recover_at(
    r: &mut l::Cursor<'_>,
    reuse_providers: bool,
    second: bool,
    stage: &mut EnrollmentStage,
) -> Result<()> {
    let root_path = r.path()?;
    let clock = r.path()?;
    let work = r.path()?;
    let bootstrap_path = r.path()?;
    let original = r.path()?;
    let backend = r.path()?;
    let worker = PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
    let worker_hash = r.array()?;
    let survivor = r.byte()?;
    r.end()?;
    root(&root_path)?;
    l::need(
        (if second {
            survivor == 2 && root_path == Path::new(l::PRIVATE_S30)
        } else {
            survivor < 2
        }) && clock == root_path.join("clock"),
    )?;
    s26::directory(&root_path.join("recovery"))?;
    l::need(
        work == root_path.join(if reuse_providers {
            if nam_root(&root_path) {
                "recovery/q"
            } else {
                "recovery/r"
            }
        } else {
            "recovery/q"
        }),
    )?;
    s26::directory(&work)?;
    let state_work = if second {
        work.join("arrangement-2")
    } else {
        work.clone()
    };
    s26::directory(&state_work)?;
    stage.phase = "BOOTSTRAP";
    let bootstrap_bytes = l::read(&bootstrap_path, BOOT_LIMIT)?;
    let boot = if second {
        parse_bootstrap_historical(&bootstrap_bytes)?
    } else {
        parse_bootstrap(&bootstrap_bytes, now(&clock)?)?
    };
    l::need(
        boot.primary == if reuse_providers && !boot.nam { 3 } else { 0 }
            && l::read(&original, 160)?.as_slice()
                == boot.namespaces[boot.primary].enrollment.original,
    )?;
    l::need(boot.nam == nam_root(&root_path))?;
    stage.phase = "START_PROVIDERS";
    let mut providers = if reuse_providers {
        None
    } else {
        Some(Providers::start(
            &root_path,
            &state_work,
            &bootstrap_path,
            &clock,
            if second { 0 } else { 1 - survivor },
        )?)
    };
    stage.phase = "PROVIDER_READINESS";
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(providers) = &mut providers {
            providers.check()?;
        }
        if boot.namespaces.iter().all(|ns| {
            ns.services
                .iter()
                .enumerate()
                .filter(|(i, _)| {
                    (boot.nam && !nam_migratable(&ns.name))
                        || *i != if second { 0 } else { 1 - survivor as usize }
                })
                .all(|(_, s)| UnixStream::connect(&s.endpoint).is_ok())
        }) {
            break;
        }
        l::need(Instant::now() < deadline)?;
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut proofs = Vec::new();
    for (index, ns) in boot.namespaces.iter().enumerate() {
        stage.scope = index;
        stage.slot = 4;
        if second {
            let time = now(&clock)?;
            let initial = wire(aw::AnchorProof::parse(&l::read(
                &work.join(format!("selected-{}", ns.name.replace('/', "-"))),
                aw::MAX_PROOF_BYTES,
            )?))?;
            let path = root_path
                .join("recovery/q/arrangement-2")
                .join(format!("selected-{}", ns.name.replace('/', "-")));
            let selected = wire(aw::AnchorProof::parse(&l::read(
                &path,
                aw::MAX_PROOF_BYTES,
            )?))?;
            let frozen = wire(selected.encode())?;
            let directory = current_directory(ns, time)?;
            let initial = proof_with_directory(ns, &initial, &directory, time)?;
            let selected = proof_with_directory(ns, &selected, &directory, time)?;
            advance_ancestry(ns, &initial, &selected, time)?;
            l::need(
                anchor(ns, &selected, time)?.arrangement_generation() == 2
                    && selected_slots(ns, &selected, time)? == [2, 3],
            )?;
            stable_proof(
                &state_work.join(format!("selected-{}", ns.name.replace('/', "-"))),
                &frozen,
            )?;
            proofs.push(selected);
        } else {
            proofs.push(if boot.nam && !nam_migratable(&ns.name) {
                let proof = discovered_at(ns, None, now(&clock)?, stage)?;
                l::need(anchor(ns, &proof, now(&clock)?)?.arrangement_generation() == 0)?;
                proof
            } else {
                migrate(ns, survivor, &work, now(&clock)?, stage)?
            });
        }
    }
    stage.scope = NAMES.len();
    stage.slot = 4;
    let time = now(&clock)?;
    let primary = boot.primary;
    stage.phase = "ORIGINAL_DISCOVERY";
    let (copies, serial) = native_material(&boot.namespaces[primary], &proofs[primary], time)?;
    stage.phase = "LOAD_HOME";
    // Migration records already occupy work. Authenticate the original home
    // through the unchanged empty-session loader, then attach its new runtime
    // to the maintained send/recv paths without replacing any retained state.
    let home_session = state_work.join("home-session");
    s26::directory(&home_session)?;
    let mut driver = s19::load_original_bytes(
        &boot.home,
        &home_session,
        backend,
        clock.clone(),
        &worker,
        worker_hash,
        home_session.join("original-kit-binding").exists(),
    )?;
    driver.sender.work = state_work.join("send");
    driver.sender.private_dir(&driver.sender.work)?;
    driver.recipient.work = state_work.join("recv");
    s26::directory(&driver.recipient.work)?;
    driver.child_receipt_root = state_work.clone();
    driver.sender.original = original;
    stage.phase = "SELECTED_ROUTES";
    let selected_enrollment = enrollment_bytes(&boot, &proofs, time, false)?;
    let sender_slots = selected_slots(&boot.namespaces[primary], &proofs[primary], time)?;
    driver.sender.pair = selected_pair(&boot.namespaces[primary], &proofs[primary], time)?;
    driver.sender.services =
        sender_slots.map(|slot| service_copy(&boot.namespaces[primary].services[slot]));
    driver.domains = sender_slots.map(|slot| boot.namespaces[primary].domains[slot]);
    let recipient_slots = selected_slots(&boot.namespaces[2], &proofs[2], time)?;
    driver.recipient.pair = selected_pair(&boot.namespaces[2], &proofs[2], time)?;
    driver.recipient.services = [
        delivery_service(&boot.namespaces[2].services[recipient_slots[0]])?,
        delivery_service(&boot.namespaces[2].services[recipient_slots[1]])?,
    ];
    driver.recipient.admission = Some((
        anchor(&boot.namespaces[2], &proofs[2], time)?.arrangement_identity(),
        recipient_slots.map(|slot| mc::Client {
            endpoint: boot.namespaces[2].services[slot].endpoint.clone(),
            capability: boot.namespaces[2].credentials[slot].discovery.clone(),
        }),
    ));
    stage.phase = "SAVE_HOME";
    s26::stable(
        &state_work.join("enrollment"),
        &home_enrollment_bytes(&boot)?,
    )?;
    s26::stable(&state_work.join("original-recovery-kit"), &boot.home)?;
    for (domain, slot) in [0usize, 1].into_iter().enumerate() {
        let target = state_work.join(if domain == 0 { "sa" } else { "sb" });
        s26::directory(&target)?;
        s26::stable(
            &target.join("config"),
            &boot.namespaces[primary].configs[slot],
        )?;
    }
    stable_bootstrap(
        &state_work.join("original-replacement-bootstrap"),
        &l::read(&bootstrap_path, BOOT_LIMIT)?,
    )?;
    stage.phase = "SAVE_DISCOVERY_ROUTES";
    delivery::save_original(
        &state_work.join("sender-original"),
        [
            (
                &driver.sender.services[0].endpoint,
                &driver.sender.services[0].catalog,
            ),
            (
                &driver.sender.services[1].endpoint,
                &driver.sender.services[1].catalog,
            ),
        ],
    )?;
    delivery::save_original(
        &state_work.join("recipient-original"),
        [
            (
                &driver.recipient.services[0].endpoint,
                &driver.recipient.services[0].catalog,
            ),
            (
                &driver.recipient.services[1].endpoint,
                &driver.recipient.services[1].catalog,
            ),
        ],
    )?;
    stage.phase = "INSTALL_ADMISSION";
    let verified = anchor(&boot.namespaces[primary], &proofs[primary], time)?;
    let admission = sender_slots.map(|slot| mc::Client {
        endpoint: boot.namespaces[primary].services[slot].endpoint.clone(),
        capability: boot.namespaces[primary].credentials[slot].discovery.clone(),
    });
    s13::install_admission_context(
        &mut driver.sender,
        verified.arrangement_identity(),
        admission,
        boot.namespaces[primary].enrollment.retention_until,
    )?;
    driver.native_copies = copies;
    driver.publication_serial = serial;
    stage.phase = "UPLOAD_INVENTORY";
    upload_inventory(&mut driver, boot.route_keys.map(|keys| keys[0]))?;
    if boot.nam {
        let own = &boot.namespaces[1];
        let slots = selected_slots(own, &proofs[1], time)?;
        let pair = selected_pair(own, &proofs[1], time)?;
        s26::directory(&state_work.join("own-recv"))?;
        let mut delivery = RecipientDelivery::from_recovery(
            pair,
            [
                delivery_service(&own.services[slots[0]])?,
                delivery_service(&own.services[slots[1]])?,
            ],
            state_work.join("own-recv"),
            clock.clone(),
            true,
        )?;
        delivery.admission = Some((
            anchor(own, &proofs[1], time)?.arrangement_identity(),
            slots.map(|slot| clients(own, false)[slot].clone()),
        ));
        driver.own_receive = Some(delivery);
    }
    driver.replacement = Some(Context {
        bootstrap: boot,
        proofs,
        selected_enrollment,
    });
    if is_nam_replacement(&driver) {
        multi_routes::initialize_replacement(&mut driver)?;
    }
    stage.phase = "REOPEN_FENCE";
    let committed_path = driver.sender.work.join("fence/committed");
    if committed_path.exists() {
        let transaction = v::Transaction::parse(
            &l::read(&committed_path, driver.sender.pair.capacity.max_body())?,
            &driver.sender.pair,
        )?;
        let committed = certificate(&driver.sender.pair, &transaction)?;
        l::need(committed.statement().kind == w::FENCE)?;
        driver.sender.install_writer(&committed)?;
        retain_writer_context(&driver, &committed)?;
        let cipher = l::read(
            &driver.sender.work.join("fence/control"),
            control_bytes(driver.sender.pair.capacity) as usize,
        )?;
        if !driver
            .native_copies
            .iter()
            .any(|(_, bytes)| *bytes == *cipher)
        {
            driver.native_copies.push((2, cipher.to_vec()));
        }
    }
    stage.phase = "REOPEN_NATIVE_PREFIX";
    reopen_native_prefix(&mut driver)?;
    // This marker contains no recovery result and no current-writer permission.
    stage.phase = "BOOTSTRAP_READY";
    s26::stable(
        &state_work.join("bootstrap-ready"),
        b"S30_SELECTED_COPIES_READY_NATIVE_REPLAY_AND_FENCE_REQUIRED\n",
    )?;
    s26::stale_socket(&work.join("c.sock"))?;
    stage.phase = "SERVE";
    let result = s19::serve_driver(&work, driver);
    if let Some(providers) = &mut providers {
        result.and(providers.finish())
    } else {
        result
    }
}
fn coordinator(endpoint: &Path, op: u8) -> Result<Vec<u8>> {
    let mut stream = UnixStream::connect(endpoint).map_err(|_| Error::StorageUnavailable)?;
    stream
        .set_read_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .set_write_timeout(Some(Duration::from_secs(30)))
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .write_all(b"PNDR-NATIVE-COORD-v1\n")
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .write_all(&[op])
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .write_all(&0u64.to_be_bytes())
        .map_err(|_| Error::StorageUnavailable)?;
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|_| Error::StorageUnavailable)?;
    let mut header = vec![0; b"PNDR-NATIVE-COORD-RESULT-v1\n".len() + 9];
    stream
        .read_exact(&mut header)
        .map_err(|_| Error::StorageUnavailable)?;
    let magic = b"PNDR-NATIVE-COORD-RESULT-v1\n";
    l::need(header[..magic.len()] == magic[..] && header[magic.len()] == 0)?;
    let length = u64::from_be_bytes(
        header[magic.len() + 1..]
            .try_into()
            .map_err(|_| Error::Invalid)?,
    ) as usize;
    l::need(length <= w::S28Local::MAX_INVENTORY_BYTES)?;
    let mut out = vec![0; length];
    stream
        .read_exact(&mut out)
        .map_err(|_| Error::StorageUnavailable)?;
    Ok(out)
}
fn discovery_worker(r: &mut l::Cursor<'_>) -> Result<()> {
    let bootstrap = r.path()?;
    let clock = r.path()?;
    let endpoint = r.path()?;
    let original_discovery = r.path()?;
    let output = r.path()?;
    r.end()?;
    let time = now(&clock)?;
    let boot = parse_bootstrap_historical(&l::read(&bootstrap, BOOT_LIMIT)?)?;
    let inbound = if boot.primary == 0 { 1 } else { 2 };
    let requested = l::read(&original_discovery, 4096)?;
    let incoming = if requested.as_slice() == original_scope(&boot.namespaces[inbound])?.as_slice()
    {
        inbound
    } else {
        l::need(
            requested.as_slice() == original_scope(&boot.namespaces[boot.primary])?.as_slice(),
        )?;
        boot.primary
    };
    let selected = coordinator(&endpoint, 42)?;
    let mut r = l::Cursor::new(&selected);
    r.tag(if boot.nam {
        b"PNDRS30DISC\x02"
    } else {
        b"PNDRS30DISC\x01"
    })?;
    let mut proofs: Vec<Option<aw::AnchorProof>> =
        (0..boot.namespaces.len()).map(|_| None).collect();
    proofs[boot.primary] = Some(wire(aw::AnchorProof::parse(r.blob(aw::MAX_PROOF_BYTES)?))?);
    let enrollment = r.blob(16384)?.to_vec();
    l::need(r.byte()? as usize == boot.namespaces.len() - 1)?;
    for index in (0..boot.namespaces.len()).filter(|i| *i != boot.primary) {
        l::need(r.blob(32)? == boot.namespaces[index].name.as_bytes())?;
        proofs[index] = Some(wire(aw::AnchorProof::parse(r.blob(aw::MAX_PROOF_BYTES)?))?);
    }
    r.end()?;
    let proofs: Vec<_> = proofs
        .into_iter()
        .collect::<Option<Vec<_>>>()
        .ok_or(Error::Denied)?;
    for (ns, proof) in boot.namespaces.iter().zip(&proofs) {
        verify_current_directory(ns, &proof.directory, time)?;
        anchor(ns, proof, time)?
            .activation_state()
            .map_err(|_| Error::Denied)?;
    }
    l::need(enrollment_bytes(&boot, &proofs, time, false)? == enrollment)?;
    let ns = &boot.namespaces[incoming];
    let slots = selected_slots(ns, &proofs[incoming], time)?;
    let mut raw = b"PNDRS17RD\x02".to_vec();
    let mut values = Vec::new();
    for slot in slots {
        let prefix = catalog(&ns.services[slot])?;
        raw.extend((prefix.objects().len() as u16).to_be_bytes());
        let mut copy = Vec::new();
        for receipt in prefix.objects() {
            let bytes = fetch(&ns.services[slot], receipt)?;
            raw.extend(encode_association(&a::Association::from_receipt(receipt)));
            l::blob(&mut raw, &bytes)?;
            copy.push(bytes);
        }
        copy.sort();
        values.push(copy);
    }
    l::need(values[0] == values[1])?;
    l::write(&output, &raw)
}
pub(super) fn run(raw: &[u8]) -> Result<()> {
    let mut r = l::Cursor::new(raw);
    r.tag(PLAN)?;
    match r.byte()? {
        1 => {
            let root = r.path()?;
            let clock = r.path()?;
            r.end()?;
            enroll(&root, &clock)
        }
        2 => recover(&mut r, false, false),
        3 => {
            let root = r.path()?;
            let clock = r.path()?;
            let bootstrap = r.path()?;
            let absent = r.byte()?;
            r.end()?;
            serve_providers(&root, &clock, &bootstrap, absent)
        }
        4 => discovery_worker(&mut r),
        5 => recover(&mut r, true, false),
        6 => advance(&mut r),
        7 => recover(&mut r, false, true),
        8 => recover(&mut r, true, true),
        9 => admit_bookkeeping(&mut r),
        10 => renew_directory(&mut r),
        11 => {
            let mut check = l::Cursor::new(raw);
            check.tag(PLAN)?;
            check.byte()?;
            l::need(nam_root(&check.path()?))?;
            recover(&mut r, true, false)
        }
        _ => Err(Error::Denied),
    }
}

#[cfg(test)]
mod nam_scope_tests {
    use super::*;
    #[test]
    fn nam_peer_retention_routing_keeps_preloss_and_other_scopes_original() {
        let run = Path::new(l::PRIVATE_NAM_S09);
        assert!(!nam_selected_peer_retention(
            &run.join("p/send"),
            "q/r",
            false
        ));
        assert!(nam_selected_peer_retention(
            &run.join("p/send"),
            "q/r",
            true
        ));
        for (work, namespace) in [
            (run.join("q/send"), "q/r"),
            (run.join("recovery/q/send"), "q/r"),
            (run.join("p/send"), "p/r"),
            (run.join("p/send"), "q/s"),
            (Path::new(l::PRIVATE_DPOS_P10).join("p/send"), "q/r"),
        ] {
            assert!(!nam_selected_peer_retention(&work, namespace, true));
        }
    }
    #[test]
    #[ignore = "read-only verification of the retained NAM S09 original and selected public proof"]
    fn nam_retained_peer_selection_proof_rechecks_scope_epoch_and_context() -> Result<()> {
        let run = Path::new(l::PRIVATE_NAM_S09);
        let time = now(&run.join("clock"))?;
        let boot = parse_bootstrap(
            &l::read(&run.join("q/original-replacement-bootstrap"), BOOT_LIMIT)?,
            time,
        )?;
        l::need(boot.nam)?;
        let ns = &boot.namespaces[1];
        let selected = wire(aw::AnchorProof::parse(&l::read(
            &run.join("recovery/q/selected-q-r"),
            aw::MAX_PROOF_BYTES,
        )?))?;
        assert_eq!(
            checked_peer_retention_slots(ns, &selected, &selected, time)?,
            [1, 2]
        );
        let other_scope = wire(aw::AnchorProof::parse(&l::read(
            &run.join("recovery/q/selected-q-s"),
            aw::MAX_PROOF_BYTES,
        )?))?;
        assert!(checked_peer_retention_slots(ns, &selected, &other_scope, time).is_err());
        let mut original_epoch = selected.clone();
        original_epoch.epochs.truncate(1);
        original_epoch.epochs[0].transition = None;
        assert_eq!(
            anchor(ns, &original_epoch, time)?.arrangement_generation(),
            0
        );
        assert!(checked_peer_retention_slots(ns, &selected, &original_epoch, time).is_err());
        let mut wrong_context = selected.clone();
        wrong_context.enrollment.original[159] ^= 1;
        assert!(checked_peer_retention_slots(ns, &selected, &wrong_context, time).is_err());
        Ok(())
    }
    #[test]
    fn nam_replacement_scope_excludes_alice_writer_and_wrong_roots() {
        assert!(nam_root(Path::new(l::PRIVATE_NAM_S09)));
        for root in [
            l::PRIVATE_NAM_S07,
            l::PRIVATE_NAM_S08,
            l::PRIVATE_DPOS_P10,
            l::PRIVATE_DPOS_P11,
        ] {
            assert!(!nam_root(Path::new(root)));
        }
        assert_eq!(NAM_NAMES, ["q/s", "q/r", "p/r", "p/s"]);
        for name in ["q/s", "q/r"] {
            assert!(nam_migratable(name));
        }
        for name in ["p/s", "p/r", "r/s", "q/sa", "q/s/nested", "q/../p/s"] {
            assert!(!nam_migratable(name));
        }
    }
    #[test]
    fn nam_bootstrap_refuses_legacy_shape_and_truncated_key_binding() {
        let mut truncated = NAM_BOOT.to_vec();
        // Header-only or a v1 envelope cannot invent the mandatory v2 key
        // bindings or four originally enrolled signed scopes.
        assert!(parse_bootstrap_historical(&truncated).is_err());
        truncated.extend([0; 128]);
        assert!(parse_bootstrap_historical(&truncated).is_err());
        assert!(parse_bootstrap_historical(b"PNDRS30BOOT\x03").is_err());
    }
}
