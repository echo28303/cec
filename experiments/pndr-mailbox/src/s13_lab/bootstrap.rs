//! Fresh four-service enrollment. Sealing the original owner envelope completes
//! before any service activation or tested admission is permitted.
use super::*;
use pndr_mailbox::{migration::wire as w, publication::wire as p, store::Store};
use sha2::{Digest, Sha256};
use std::fs::File;
use zeroize::Zeroizing;

#[derive(Clone)]
pub struct Inputs {
    pub original: PathBuf,
    pub backend: PathBuf,
    pub legacy_kit: PathBuf,
    pub baseline: PathBuf,
    pub helper: PathBuf,
    pub helper_hash: [u8; 32],
}
pub struct Fixture {
    pub domains: Vec<l::Original>,
    pub credentials: Vec<m::MigrationCredentials>,
    pub enrollment: w::Enrollment,
    pub proof: w::AnchorProof,
    pub roster: d::Roster,
    pub authority: SigningKey,
    pub envelope: PathBuf,
    pub scopes: PathBuf,
    pub clock: PathBuf,
    pub roots: [PathBuf; 4],
}
pub struct OriginalRecovery {
    pub enrollment: w::Enrollment,
    pub discovery: [pndr_mailbox::migration_client::Client; 4],
}
/// Authenticate the original sealed enrollment for controller-only AUDITs.
/// No persisted provider configuration or signing material is opened here.
pub fn open_original_recovery(ctx: &ColdContext, output: &Path) -> Result<OriginalRecovery> {
    need(output == ctx.work.join("k"))?;
    let enrollment_path = output.join("original-enrollment");
    let legacy = output.join("original-legacy");
    let scopes = output.join("original-scopes");
    helper(
        output,
        "original-kit-open",
        &ctx.config.bootstrap,
        2,
        &[
            &ctx.config.bootstrap.original,
            &ctx.config.bootstrap.backend,
            &ctx.envelope,
            &enrollment_path,
            &legacy,
            &scopes,
        ],
    )?;
    let enrollment = checked(w::Enrollment::parse(&read(
        &enrollment_path,
        w::MAX_ENROLLMENT_BYTES,
    )?))?;
    let raw = Zeroizing::new(read(&scopes, 65536)?);
    let mut reader = Cursor { raw: &raw, at: 0 };
    reader.tag(b"PNDRS13P\x01")?;
    need(reader.take(32)? == checked(enrollment.identity())?)?;
    let mut discovery = Vec::new();
    for slot in 0..4 {
        need(reader.take(1)? == [slot as u8])?;
        let endpoint = reader.path()?;
        need(endpoint == ctx.roots[slot].join("m.sock"))?;
        reader.blob(2048)?; // original catalog scope
        reader.blob(2048)?; // original journal READ scope
        reader.blob(2048)?; // original journal RECOVERY scope
        reader.blob(8192)?; // original bounded admission scope
        let pin = pndr_mailbox::protocol::Pin::new(
            enrollment.network,
            enrollment.domains[slot].key,
            &Metrics::default(),
        )?;
        let credentials = m::MigrationCredentials::parse(reader.blob(2048)?, &pin)?;
        need(
            credentials.slot == slot as u8
                && credentials.enrollment == checked(enrollment.identity())?
                && credentials.namespace == enrollment.namespaces[slot]
                && *pin.service() == enrollment.domains[slot].service,
        )?;
        discovery.push(pndr_mailbox::migration_client::Client {
            endpoint,
            capability: credentials.discovery,
        });
    }
    reader.end()?;
    Ok(OriginalRecovery {
        enrollment,
        discovery: discovery.try_into().map_err(|_| Error::Invalid)?,
    })
}
fn checked<T>(value: w::Result<T>) -> Result<T> {
    value.map_err(|_| Error::Denied)
}
fn blob(raw: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    raw.extend(
        u32::try_from(value.len())
            .map_err(|_| Error::Invalid)?
            .to_be_bytes(),
    );
    raw.extend(value);
    Ok(())
}
fn path(raw: &mut Vec<u8>, value: &Path) -> Result<()> {
    inside(value)?;
    blob(raw, value.to_str().ok_or(Error::Invalid)?.as_bytes())
}
fn executable(path: &Path, expected: [u8; 32]) -> Result<()> {
    need(
        path.is_absolute()
            && path.starts_with("/media/echo/WD4TB1/privacy_coin/cec/.local/artifact-store"),
    )?;
    let mut current = PathBuf::from("/");
    for part in path.components() {
        if let std::path::Component::Normal(part) = part {
            current.push(part);
            need(
                !std::fs::symlink_metadata(&current)
                    .map_err(|_| Error::StorageUnavailable)?
                    .file_type()
                    .is_symlink(),
            )?;
        }
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::StorageUnavailable)?;
    let metadata = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o777 == 0o500
            && metadata.len() <= 1073741824,
    )?;
    let mut digest = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let length = file
            .read(&mut buffer)
            .map_err(|_| Error::StorageUnavailable)?;
        if length == 0 {
            break;
        }
        digest.update(&buffer[..length]);
    }
    need(<[u8; 32]>::from(digest.finalize()) == expected)
}
fn helper(work: &Path, name: &str, inputs: &Inputs, role: u8, paths: &[&Path]) -> Result<()> {
    use std::os::unix::process::ExitStatusExt;
    executable(&inputs.helper, inputs.helper_hash)?;
    let mut plan = Zeroizing::new(b"PNDRS13Q\x01".to_vec());
    plan.push(role);
    for input in paths {
        path(&mut plan, input)?;
    }
    let plan_path = work.join(format!("{name}-plan"));
    write(&plan_path, &plan)?;
    fn capture(path: &Path) -> Result<File> {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| Error::StorageUnavailable)
    }
    let stdout = capture(&work.join(format!("{name}-stdout")))?;
    let stderr = capture(&work.join(format!("{name}-stderr")))?;
    let started = Instant::now();
    let mut child = std::process::Command::new(&inputs.helper)
        .arg(&plan_path)
        .stdin(std::process::Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .map_err(|_| Error::StorageUnavailable)?;
    let deadline = started + Duration::from_secs(120);
    let (status, timed_out) = loop {
        if let Some(status) = child.try_wait().map_err(|_| Error::StorageUnavailable)? {
            break (status, false);
        }
        if Instant::now() >= deadline {
            child.kill().map_err(|_| Error::StorageUnavailable)?;
            break (child.wait().map_err(|_| Error::StorageUnavailable)?, true);
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    // Persist the actual child result before evaluating its success or output.
    let success = status.success();
    let mut receipt = b"PNDRS13-CHILD-EXIT\x01".to_vec();
    receipt.extend(status.into_raw().to_be_bytes());
    receipt.extend((started.elapsed().as_millis() as u64).to_be_bytes());
    receipt.push(u8::from(timed_out));
    write(&work.join(format!("{name}-exit")), &receipt)?;
    executable(&inputs.helper, inputs.helper_hash)?;
    need(success && !timed_out)
}
fn native_baseline(path: &Path) -> Result<p::NativeBinding> {
    let raw = Zeroizing::new(read(path, 262144)?);
    let mut cursor = Cursor { raw: &raw, at: 0 };
    cursor.tag(b"PNDRS12U\x01")?;
    cursor.blob(67058)?;
    cursor.blob(8192)?;
    cursor.blob(8192)?;
    let binding = p::NativeBinding::parse(cursor.blob(201)?).map_err(|_| Error::Denied)?;
    cursor.end()?;
    need(
        binding.head != [0; 32] && binding.archive_digest != [0; 32] && binding.archive_length > 0,
    )?;
    Ok(binding)
}
fn role_scopes(
    domains: &[l::Original],
    credentials: &[m::MigrationCredentials],
    enrollment: &w::Enrollment,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut scopes = Zeroizing::new(b"PNDRS13P\x01".to_vec());
    scopes.extend(checked(enrollment.identity())?);
    for (slot, domain) in domains.iter().enumerate() {
        scopes.push(slot as u8);
        let route = domain.root.join("m.sock");
        let route = route.to_str().ok_or(Error::Invalid)?.as_bytes();
        need(route.len() <= 100)?;
        blob(&mut scopes, route)?;
        let catalog = &domain.catalog;
        let mut payload = Zeroizing::new(b"PNDRS13R\x01".to_vec());
        payload.extend((route.len() as u16).to_be_bytes());
        payload.extend(route);
        for id in [
            catalog.pin().network(),
            catalog.pin().public_key(),
            catalog.namespace(),
            catalog.catalog(),
            catalog.config_digest(),
        ] {
            payload.extend(id);
        }
        payload.extend(catalog.max_events().to_be_bytes());
        payload.extend(catalog.account());
        payload.extend(catalog.policy());
        payload.extend(catalog.generation().to_be_bytes());
        payload.extend(catalog.discover().bytes());
        payload.extend(catalog.read().bytes());
        blob(&mut scopes, &payload)?;
        for capability in [&domain.credentials.read, &domain.credentials.recovery] {
            let mut scope = Zeroizing::new(b"PNDRS12G\x01".to_vec());
            scope.extend((route.len() as u16).to_be_bytes());
            scope.extend(route);
            scope.extend(domain.enrollment.encode());
            scope.extend(capability.bytes());
            blob(&mut scopes, &scope)?;
        }
        let mut admission = Zeroizing::new(b"PNDRS12H\x01".to_vec());
        admission.extend(catalog.pin().service());
        admission.push(domain.puts.len() as u8);
        for cap in &domain.puts {
            admission.extend(cap.bytes());
        }
        admission.push(domain.permissions.len() as u8);
        for permission in &domain.permissions {
            admission.extend(permission.bytes());
        }
        blob(&mut scopes, &admission)?;
        blob(&mut scopes, &credentials[slot].encode()?)?;
    }
    Ok(scopes)
}
pub fn create(work: &Path, inputs: &Inputs) -> Result<Fixture> {
    pndr_mailbox::private_root(work)?;
    let original: [u8; 160] = read(&inputs.original, 160)?
        .try_into()
        .map_err(|_| Error::Invalid)?;
    let network = original[..32].try_into().map_err(|_| Error::Invalid)?;
    let native = native_baseline(&inputs.baseline)?;
    let session = l::random()?;
    let clock = if l::is_s21_path(work) {
        let directory = work.join("clock");
        std::fs::create_dir(&directory).map_err(|_| Error::StorageUnavailable)?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))
            .map_err(|_| Error::StorageUnavailable)?;
        directory.join("t")
    } else {
        work.join("t")
    };
    write(&clock, &101u64.to_be_bytes())?;
    let roots: [PathBuf; 4] =
        std::array::from_fn(|slot| work.join(format!("{}", (b'a' + slot as u8) as char)));
    for root in &roots {
        need(root.join("m.sock").as_os_str().len() <= 100)?;
    }
    let mut domains = Vec::new();
    for root in &roots {
        domains.push(l::provision_s13_domain(root, network, session, &clock)?);
    }
    let authority = fresh_key()?;
    let roster = super::roster(
        std::array::from_fn(|slot| *domains[slot].enrollment.pin.public_key()),
        network,
        &authority,
    );
    let signed = sign(&roster, &authority)?;
    write(&work.join("roster"), &signed)?;
    let enrollment = w::Enrollment {
        capacity: l::s13_capacity(work),
        original,
        network,
        directory_key: roster.directory_key,
        domains: std::array::from_fn(|slot| p::Domain {
            service: *domains[slot].enrollment.pin.service(),
            key: *domains[slot].enrollment.pin.public_key(),
            enrollment: domains[slot].enrollment.identity(&Metrics::default()),
        }),
        namespaces: std::array::from_fn(|slot| *domains[slot].catalog.namespace()),
        initial_slots: [0, 1],
        retention_until: 1000,
        initial_native: native,
        initial_writer_generation: 1,
        initial_session: session,
    };
    let enrollment_raw = checked(enrollment.encode())?;
    let mut credentials = Vec::new();
    for (slot, domain) in domains.iter().enumerate() {
        let store = Store::open_with_clock(
            &domain.root,
            Arc::new(Metrics::default()),
            Arc::new(Clock(clock.clone())),
        )?;
        credentials.push(store.enroll_migration(
            &enrollment,
            slot as u8,
            m::MigrationProfile {
                metadata_bytes: m::FINITE_METADATA_BYTES as u64,
                metadata_records: 4096,
            },
        )?);
    }
    let canonical = work.join("enrollment");
    write(&canonical, &enrollment_raw)?;
    let scopes = work.join("scopes");
    let scope_bytes = role_scopes(&domains, &credentials, &enrollment)?;
    write(&scopes, &scope_bytes)?;
    let envelope = work.join("original-kit");
    // No Node has started, no object has been deposited, and no arrangement has
    // activated when this real original owner-protected envelope is created.
    for root in &roots {
        need(!root.join("m.sock").exists())?;
    }
    helper(
        work,
        "seal",
        inputs,
        1,
        &[
            &inputs.original,
            &inputs.backend,
            &inputs.legacy_kit,
            &inputs.baseline,
            &canonical,
            &scopes,
            &envelope,
        ],
    )?;
    let canonical_out = work.join("opened-enrollment");
    let legacy_out = work.join("opened-legacy");
    let scopes_out = work.join("opened-scopes");
    helper(
        work,
        "open",
        inputs,
        2,
        &[
            &inputs.original,
            &inputs.backend,
            &envelope,
            &canonical_out,
            &legacy_out,
            &scopes_out,
        ],
    )?;
    need(
        read(&canonical_out, w::MAX_ENROLLMENT_BYTES)? == enrollment_raw
            && read(&scopes_out, 65536)?.as_slice() == scope_bytes.as_slice()
            && read(&legacy_out, 262144)? == read(&inputs.legacy_kit, 262144)?,
    )?;
    let mut order = b"PNDRS13-BOOTSTRAP-ORDER\x01".to_vec();
    order.extend(1u64.to_be_bytes());
    order.extend(0u64.to_be_bytes());
    order.extend(0u64.to_be_bytes());
    write(&work.join("kit-before-deposits"), &order)?;
    let proof = w::AnchorProof {
        enrollment: enrollment.clone(),
        directory: signed,
        epochs: vec![w::EpochProof {
            history: Vec::new(),
            transition: None,
        }],
    };
    write(&work.join("genesis-proof"), &checked(proof.encode())?)?;
    Ok(Fixture {
        domains,
        credentials,
        enrollment,
        proof,
        roster,
        authority,
        envelope,
        scopes,
        clock,
        roots,
    })
}
