//! Prospective S23 mode in the maintained S17 coordinator. Fresh enrollment
//! seals original routes before provider/listener exposure. The primary owns
//! isolated backend/Tor/gateway startup from emitted exact plans/configs.
//! No direct backend endpoint is installed in a wallet-facing Service.
use super::*;
use ed25519_dalek::{Signer, SigningKey};
use pndr_mailbox::{migration::pndr_directory as d, private_gateway as g, s23_bootstrap as b};
use std::{
    os::fd::AsRawFd,
    time::{SystemTime, UNIX_EPOCH},
};
#[path = "s23_observer_fixture.rs"]
mod observer_fixture;
#[path = "s23_retained_upload.rs"]
mod retained_upload;
#[path = "s23_service_workload.rs"]
mod service_workload;

pub(super) const TAG: &[u8] = b"PNDRS23D\x01";
const UPLOAD_ACK: &[u8] = b"PNDRS23UPLOAD\x01";
const FRESH_AUTHORITY_SECONDS: u64 = 24 * 3600;
const OPERATOR_ISSUER: &str = "route-issuer.key";

fn authority_window(start: u64, selected: bool) -> Result<(u64, u64)> {
    let lifetime = if selected {
        FRESH_AUTHORITY_SECONDS
    } else {
        6 * 3600
    };
    Ok((start, start.checked_add(lifetime).ok_or(Error::Invalid)?))
}

fn selected_operator(root: &Path, operator: &Path) -> Result<()> {
    let selected = Path::new(l::PRIVATE_S23).join("rescue-01");
    l::need(root == selected.join("p") && operator == selected.join("OPERATOR"))?;
    pndr_mailbox::private_root(operator).map(|_| ())
}

fn operator_issuer(raw: &[u8], expected: p::Id) -> Result<SigningKey> {
    let seed = Zeroizing::new(<[u8; 32]>::try_from(raw).map_err(|_| Error::Denied)?);
    let issuer = SigningKey::from_bytes(&seed);
    l::need(issuer.verifying_key().to_bytes() == expected)?;
    Ok(issuer)
}

/// Reopening verifies the retained signer against original signed authority.
/// Missing, corrupt or mismatched material fails; this path never issues a key,
/// renews authority, or changes original/current route floors.
fn checked_operator_authority(
    root: &Path,
    operator: &Path,
    bootstrap: &b::Bootstrap,
) -> Result<()> {
    selected_operator(root, operator)?;
    let config = bootstrap.configs.first().ok_or(Error::Denied)?;
    let issuer = operator_issuer(
        &l::read(&operator.join(OPERATOR_ISSUER), 32)?,
        config.binding.directory_key,
    )?;
    let key = issuer.verifying_key().to_bytes();
    l::need(config.binding.directory_key == key)?;
    checked_original_signed_authority(&bootstrap.configs, &bootstrap.directory)
}

/// Authenticate rooted original public metadata without opening an issuer home.
/// This retains the original signature and one-day window checks independently
/// of whether a separately administered same-root successor is installed.
fn checked_original_signed_authority(configs: &[g::Config], directory: &[u8]) -> Result<()> {
    let config = configs.first().ok_or(Error::Denied)?;
    let key = config.binding.directory_key;
    for config in configs {
        l::need(config.binding.directory_key == key)?;
        g::routes::Trust::from_retained(config.binding.clone(), &config.manifest)
            .map_err(|_| Error::Denied)?;
    }
    d::DirectoryTrust::from_retained(config.binding.network, key, directory)
        .map_err(|_| Error::Denied)?;
    let manifest = g::routes::Manifest::parse(
        config
            .manifest
            .get(..config.manifest.len().checked_sub(64).ok_or(Error::Denied)?)
            .ok_or(Error::Denied)?,
    )
    .map_err(|_| Error::Denied)?;
    let roster = d::Roster::parse(
        directory
            .get(..directory.len().checked_sub(64).ok_or(Error::Denied)?)
            .ok_or(Error::Denied)?,
    )
    .map_err(|_| Error::Denied)?;
    l::need(
        roster.not_before == manifest.not_before
            && roster.expires_at == manifest.expires_at
            && manifest.expires_at.checked_sub(manifest.not_before)
                == Some(FRESH_AUTHORITY_SECONDS),
    )
}

fn inspect_operator_authority(r: &mut l::Cursor<'_>, root: &Path) -> Result<()> {
    let operator = r.path()?;
    let reserve = u64::from_be_bytes(r.array()?);
    r.end()?;
    l::need(authority_reserve_allowed(root, reserve))?;
    selected_operator(root, &operator)?;
    let bootstrap = b::Bootstrap::decode(&l::read(&root.join("original-payload"), b::MAX_BYTES)?)?;
    checked_operator_authority(root, &operator, &bootstrap)?;
    inspect_effective_authority(root, &bootstrap, reserve, true)
}

/// Closed administrative inspection role31: public original/floor/funding only.
/// Its plan contains no operator path and cannot load or test an issuer seed.
fn inspect_transport_authority(r: &mut l::Cursor<'_>, root: &Path) -> Result<()> {
    let reserve = u64::from_be_bytes(r.array()?);
    r.end()?;
    l::need(root == Path::new(l::PRIVATE_S23).join("rescue-01/p"))?;
    l::need(authority_reserve_allowed(root, reserve))?;
    let bootstrap = b::Bootstrap::decode(&l::read(&root.join("original-payload"), b::MAX_BYTES)?)?;
    checked_original_signed_authority(&bootstrap.configs, &bootstrap.directory)?;
    inspect_effective_authority(root, &bootstrap, reserve, false)
}

fn inspect_effective_authority(
    root: &Path,
    bootstrap: &b::Bootstrap,
    reserve: u64,
    issuer_key_access: bool,
) -> Result<()> {
    let now = time()?;
    let first = bootstrap.configs.first().ok_or(Error::Denied)?;
    let update = pndr_mailbox::authority_store::read_selected(
        &root.join("authority-floor"),
        pndr_mailbox::authority_renewal::MAX_BYTES,
    )
    .map_err(|_| Error::Denied)?
    .map(|raw| pndr_mailbox::authority_renewal::Bundle::decode(&raw).map_err(|_| Error::Denied))
    .transpose()?;
    if let Some(update) = &update {
        pndr_mailbox::authority_renewal::check(
            &first.binding,
            &first.manifest,
            &bootstrap.directory,
            None,
            update,
            now,
        )
        .map_err(|_| Error::Denied)?;
    }
    let mut minimum = u64::MAX;
    for config in &bootstrap.configs {
        let (start, end) = if let Some(update) = &update {
            let raw = update.terminal().map_err(|_| Error::Denied)?;
            let m =
                g::routes::Manifest::parse(&raw[..raw.len() - 64]).map_err(|_| Error::Denied)?;
            (m.not_before, m.expires_at)
        } else {
            config.route_validity().map_err(|_| Error::Denied)?
        };
        minimum = minimum.min(remaining_authority(start, end, now, reserve)?);
    }
    let first = bootstrap.configs.first().ok_or(Error::Denied)?;
    let mut trust = d::DirectoryTrust::from_retained(
        first.binding.network,
        first.binding.directory_key,
        &bootstrap.directory,
    )
    .map_err(|_| Error::Denied)?;
    let effective_directory = update
        .as_ref()
        .map(|u| u.directory.as_slice())
        .unwrap_or(&bootstrap.directory);
    trust
        .verify(effective_directory, now)
        .map_err(|_| Error::Denied)?;
    let roster = d::Roster::parse(&effective_directory[..effective_directory.len() - 64])
        .map_err(|_| Error::Denied)?;
    let effective_lifetime = roster
        .expires_at
        .checked_sub(roster.not_before)
        .ok_or(Error::Denied)?;
    minimum = minimum.min(remaining_authority(
        roster.not_before,
        roster.expires_at,
        now,
        reserve,
    )?);
    let (logical_now, admission_until, funded_until) = inspect_original_funding(root, bootstrap)?;
    // Contacts are independently checked by the wallet's existing signed-bundle
    // verifier. Policy horizons alone never establish receipt currentness.
    if issuer_key_access {
        println!(
            "S23_OPERATOR_AUTHORITY PASS key_matches_original=true validity_seconds={effective_lifetime} wall_minimum_remaining_seconds={minimum} required_remaining_seconds={reserve} route_configs=4 directory_rosters=1 renewal=SAME_ROOT_SUPPORTED"
        );
    } else {
        println!(
            "S23_TRANSPORT_AUTHORITY PASS original_signatures_verified=true issuer_key_access=false validity_seconds={effective_lifetime} wall_minimum_remaining_seconds={minimum} required_remaining_seconds={reserve} route_configs=4 directory_rosters=1 renewal=SAME_ROOT_SUPPORTED"
        );
    }
    println!(
        "S23_LOGICAL_FUNDING_VALIDITY PASS namespaces=4 original_config_digest_matches=true original_capability_signatures=true logical_now={logical_now} minimum_new_admission_until={admission_until} minimum_funded_until={funded_until} admission_remaining_ticks={} funded_remaining_ticks={} receipt_currentness=NOT_CHECKED",
        admission_until - logical_now,
        funded_until - logical_now
    );
    Ok(())
}

fn authority_reserve_allowed(root: &Path, reserve: u64) -> bool {
    let maximum = if root == Path::new(l::PRIVATE_S23).join("rescue-01/p") {
        22_800
    } else {
        3600
    };
    (1..=maximum).contains(&reserve)
}

fn selected4_financial_listener(role: u8, root: &Path, capacity: w::Capacity) -> bool {
    matches!(role, 26 | 30 | 33)
        && root == Path::new(l::PRIVATE_S23).join("rescue-01/p")
        && capacity == w::Capacity::S18LabV1
}
fn selected_retained_cold_listener(role: u8, root: &Path, capacity: w::Capacity) -> bool {
    selected_cold_root(role, root) && capacity == w::Capacity::S18LabV1
}
fn selected_cold_root(role: u8, root: &Path) -> bool {
    role == 3 && root == Path::new(l::PRIVATE_S23).join("rescue-01/s")
}
fn inspect_original_funding(root: &Path, bootstrap: &b::Bootstrap) -> Result<(u64, u64, u64)> {
    l::need(root == Path::new(l::PRIVATE_S23).join("rescue-01/p"))?;
    let clock = root.parent().ok_or(Error::Denied)?.join("clock");
    let logical_now = u64::from_be_bytes(
        l::read(&clock, 8)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    l::need(logical_now > 0)?;
    let mut reader = l::Cursor::new(bootstrap.original_kit());
    reader.tag(b"PNDRS19SK\x01")?;
    let sender_pair = checked(w::Pair::parse_for_capacity(
        reader.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let recipient_pair = checked(w::Pair::parse_for_capacity(
        reader.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    l::need(sender_pair.original[..128] == recipient_pair.original[..128])?;
    let metrics = Metrics::default();
    let mut admission_until = u64::MAX;
    let mut funded_until = u64::MAX;
    for domain in 0..2 {
        reader.array::<32>()?;
        let sender = s19::load_sender(&mut reader, &sender_pair, domain, &metrics)?;
        let recipient = s19::load_recipient(&mut reader, &recipient_pair, domain, &metrics)?;
        for (catalog, endpoint, name, slot) in [
            (
                &sender.catalog,
                &sender.endpoint,
                ["sa", "sb"][domain],
                domain * 2,
            ),
            (
                &recipient.catalog,
                &recipient.endpoint,
                ["ra", "rb"][domain],
                domain * 2 + 1,
            ),
        ] {
            l::need(*endpoint == root.join(format!("g{slot}/m.sock")))?;
            let policy = l::original_funding_policy(&root.join(name), catalog)?;
            l::need(
                logical_now < policy.new_admission_until
                    && logical_now < policy.max_funded_until
                    && logical_now
                        .checked_add(policy.drain)
                        .is_some_and(|end| end <= policy.max_funded_until),
            )?;
            admission_until = admission_until.min(policy.new_admission_until);
            funded_until = funded_until.min(policy.max_funded_until);
        }
    }
    reader.end()?;
    l::need(l::read(&clock, 8)?.as_slice() == logical_now.to_be_bytes())?;
    Ok((logical_now, admission_until, funded_until))
}

fn remaining_authority(start: u64, end: u64, now: u64, reserve: u64) -> Result<u64> {
    l::need(now >= start && now < end)?;
    let remaining = end.checked_sub(now).ok_or(Error::Denied)?;
    l::need(remaining >= reserve)?;
    Ok(remaining)
}
// Two independent provider domains, each hosting separately granted sender and
// recipient namespaces under its one original service identity.
const PROVIDER_SEED_DOMAIN: [usize; 4] = [0, 0, 1, 1];
fn shared_service_enrollment(raw: &[u8]) -> Result<()> {
    let mut r = l::Cursor::new(raw);
    r.tag(b"PNDRS17EN\x01")?;
    let sender = checked(w::Pair::parse_for_capacity(
        r.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let recipient = checked(w::Pair::parse_for_capacity(
        r.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    for domain in 0..2 {
        for _scope in 0..2 {
            r.array::<32>()?; // Network, already bound by original provisioning.
            let service = r.array::<32>()?;
            let key = r.array::<32>()?;
            for _ in 0..6 {
                r.array::<32>()?;
            }
            r.array::<8>()?;
            l::need(
                service == sender.domains[domain].service
                    && key == sender.domains[domain].key
                    && service == recipient.domains[domain].service
                    && key == recipient.domains[domain].key,
            )?;
        }
    }
    r.end()
}
fn time() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::StorageUnavailable)
}
fn private_dir(path: &Path) -> Result<()> {
    l::need(l::is_s23_path(path))?;
    std::fs::create_dir(path).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
        .map_err(|_| Error::StorageUnavailable)?;
    pndr_mailbox::private_root(path).map(|_| ())
}
fn executable(r: &mut l::Cursor<'_>) -> Result<(PathBuf, p::Id)> {
    let path = PathBuf::from(std::str::from_utf8(r.blob(1000)?).map_err(|_| Error::Invalid)?);
    let digest = r.array()?;
    l::need(immutable_executable_hash(&path)? == digest)?;
    Ok((path, digest))
}
fn helper(
    work: &Path,
    name: &str,
    executable: &(PathBuf, p::Id),
    role: u8,
    paths: [&Path; 4],
) -> Result<()> {
    l::need(immutable_executable_hash(&executable.0)? == executable.1)?;
    let plan = helper_plan(role, paths)?;
    let plan_path = work.join(format!("{name}.plan"));
    l::write(&plan_path, &plan)?;
    let capture = |suffix: &str| {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(work.join(format!("{name}.{suffix}")))
            .map_err(|_| Error::StorageUnavailable)
    };
    let mut command = Command::new(&executable.0);
    command
        .arg(&plan_path)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(capture("stdout")?)
        .stderr(capture("stderr")?);
    bounded_child(&mut command, 180, &work.join(format!("{name}.exit")))?;
    l::need(
        immutable_executable_hash(&executable.0)? == executable.1
            && l::read(&work.join(format!("{name}.stdout")), 4096)?.as_slice()
                == b"S23_ENROLL PASS\n"
            && l::read(&work.join(format!("{name}.stderr")), 4096)?.is_empty(),
    )
}
fn helper_plan(role: u8, paths: [&Path; 4]) -> Result<Zeroizing<Vec<u8>>> {
    let mut plan = Zeroizing::new(b"PNDRS23E\x01".to_vec());
    plan.push(role);
    for path in paths {
        path_blob(&mut plan, path)?;
    }
    Ok(plan)
}
fn checked_original_capture(
    expected_plan: &[u8],
    plan: &[u8],
    exit: &[u8],
    stdout: &[u8],
    stderr: &[u8],
) -> Result<()> {
    child_exit_success(exit)?;
    l::need(plan == expected_plan && stdout == b"S23_ENROLL PASS\n" && stderr.is_empty())
}
fn present(path: &Path) -> Result<bool> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Error::StorageUnavailable),
    }
}
fn open_cold_original(root: &Path, executable: &(PathBuf, p::Id), paths: [&Path; 4]) -> Result<()> {
    let plan = root.join("open-original.plan");
    if selected_cold_root(3, root) && present(&plan)? {
        l::need(immutable_executable_hash(&executable.0)? == executable.1)?;
        // This authenticates only an exact original decrypt capture. It grants
        // no discovery result, financial state, writer permit or current tip.
        return checked_original_capture(
            &helper_plan(2, paths)?,
            &l::read(&plan, 8192)?,
            &l::read(&root.join("open-original.exit"), 64)?,
            &l::read(&root.join("open-original.stdout"), 4096)?,
            &l::read(&root.join("open-original.stderr"), 4096)?,
        );
    }
    for path in [
        plan,
        root.join("open-original.exit"),
        root.join("open-original.stdout"),
        root.join("open-original.stderr"),
        paths[3].to_path_buf(),
    ] {
        l::need(!present(&path)?)?;
    }
    helper(root, "open-original", executable, 2, paths)
}
fn directory(
    info: &b::OriginalInfo,
    driver: &Driver,
    standbys: &[l::Original; 2],
    logical_now: u64,
    authority: &SigningKey,
    start: u64,
    end: u64,
) -> Result<Vec<u8>> {
    let catalogs = [
        &driver.sender.services[0].catalog,
        &driver.sender.services[1].catalog,
        &standbys[0].catalog,
        &standbys[1].catalog,
    ];
    let active = b::active_directory_keys(&info.sender, &info.recipient)?;
    l::need(
        (0..2).all(|domain| *catalogs[domain].pin().public_key() == active[domain])
            && standbys
                .iter()
                .all(|service| l::original_capacity(service) == w::Capacity::S18LabV1),
    )?;
    let profile = a::Policy::s18_laboratory([0; 32], [0; 32]);
    l::need(logical_now > 0 && logical_now < profile.new_admission_until)?;
    let retention = profile
        .max_funded_until
        .checked_sub(logical_now)
        .ok_or(Error::Denied)?;
    let roster = d::Roster {
        network: info.sender.original[..32]
            .try_into()
            .map_err(|_| Error::Invalid)?,
        directory_key: authority.verifying_key().to_bytes(),
        generation: 1,
        not_before: start,
        expires_at: end,
        services: std::array::from_fn(|slot| d::Descriptor {
            slot: slot as u8,
            service: *catalogs[slot].pin().service(),
            public_key: *catalogs[slot].pin().public_key(),
            protocol: d::MAILBOX_PROTOCOL,
            suite: d::ED25519_SHA256_SUITE,
            operator: format!("local-domain-{slot}"),
            failure_domain: format!("domain-{slot}"),
            endpoint: b::DIRECTORY_PROVIDER_ALIASES[slot].to_owned(),
            // Public eligibility declarations only; actual signed funded grants
            // and server admission remain independently authoritative. C/D are
            // real provisioned standbys, never selected routes or active coverage.
            limits: d::Limits {
                objects: u64::from(catalogs[slot].read().grant().max_objects),
                bytes: catalogs[slot].read().grant().max_bytes,
                object_bytes: u64::from(catalogs[slot].read().grant().max_object),
                catalog_records: catalogs[slot].max_events(),
                control_records: profile.completion_records,
                // Eligibility ceiling, NOT a funded migration grant. This
                // namespace has no migration registry; actual migration uses
                // the separate explicit nonfinancial qualification fixture.
                migration_records: 64,
                completion_objects: profile.completion_objects,
                completion_bytes: profile.completion_bytes,
                retention_seconds: retention,
            },
        }),
    };
    b::check_directory_association(&roster, &info.sender, &info.recipient)?;
    let mut raw = roster.encode().map_err(|_| Error::Invalid)?;
    raw.extend(
        authority
            .sign(&d::signature_message(&raw).map_err(|_| Error::Invalid)?)
            .to_bytes(),
    );
    let mut trust =
        d::DirectoryTrust::new(roster.network, roster.directory_key).map_err(|_| Error::Denied)?;
    trust.verify(&raw, start).map_err(|_| Error::Denied)?;
    Ok(raw)
}
fn original_manifest(
    info: &b::OriginalInfo,
    kit: &[u8],
    authority: &SigningKey,
    onion: &str,
    engine: p::Id,
    native_key: p::Id,
    start: u64,
    end: u64,
) -> Result<(g::routes::Binding, Vec<u8>)> {
    let binding = g::routes::Binding::new(
        info.sender.original[..32]
            .try_into()
            .map_err(|_| Error::Invalid)?,
        b::native_context(&info.sender.original, &engine),
        b::enrollment_identity(kit),
        authority.verifying_key().to_bytes(),
    )
    .map_err(|_| Error::Denied)?;
    let provider_operations = [
        g::FAMILY_OBJECT,
        g::FAMILY_ADMISSION,
        g::FAMILY_CATALOG,
        g::FAMILY_JOURNAL,
        g::FAMILY_PUBLICATION,
        g::FAMILY_MIGRATION,
    ]
    .into_iter()
    .flat_map(|family| (1..=16).filter_map(move |op| g::operation_id(family, op)))
    .collect::<Vec<_>>();
    let mut routes = Vec::new();
    for slot in 0..4 {
        routes.push(
            g::routes::Route::new(
                g::routes::RouteRole::Provider,
                info.services[slot].1,
                b::PROVIDER_ALIASES[slot].to_owned(),
                onion.to_owned(),
                81 + slot as u16,
                provider_operations.clone(),
            )
            .map_err(|_| Error::Denied)?,
        );
    }
    for (role, alias, port, key, operations) in [
        (
            g::routes::RouteRole::Submission,
            b::SUBMISSION_ALIAS,
            85,
            native_key,
            vec![2, 3, 4, 5, 6, 7, 9, 10, 11, 13, 14, 15, 16],
        ),
        (
            g::routes::RouteRole::PublicHistory,
            b::HISTORY_ALIAS,
            85,
            native_key,
            vec![1, 8, 12, 17, 18, 19, 20],
        ),
        (
            g::routes::RouteRole::ReceivingBundle,
            b::RECEIVING_ALIAS,
            86,
            binding.directory_key,
            vec![1, 2],
        ),
        (
            g::routes::RouteRole::Directory,
            b::DIRECTORY_ALIAS,
            86,
            binding.directory_key,
            vec![3],
        ),
    ] {
        routes.push(
            g::routes::Route::new(
                role,
                key,
                alias.to_owned(),
                onion.to_owned(),
                port,
                operations,
            )
            .map_err(|_| Error::Denied)?,
        );
    }
    let manifest = g::routes::Manifest::new(binding.clone(), 1, [0; 32], start, end, routes)
        .map_err(|_| Error::Denied)?;
    let mut raw = manifest.encode().map_err(|_| Error::Invalid)?;
    raw.extend(
        authority
            .sign(&g::routes::signature_message(&raw).map_err(|_| Error::Invalid)?)
            .to_bytes(),
    );
    Ok((binding, raw))
}
fn publish_bootstrap(root: &Path, bootstrap: &b::Bootstrap) -> Result<()> {
    for (slot, config) in bootstrap.configs.iter().enumerate() {
        l::write(
            &root.join(format!("gateway-{slot}.config")),
            &config.encode().map_err(|_| Error::Denied)?,
        )?;
    }
    l::write(&root.join("service-directory"), &bootstrap.directory)?;
    let enrollment = bootstrap.original_enrollment()?;
    let path = root.join("enrollment");
    if path.exists() {
        l::need(l::read(&path, 8192)?.as_slice() == enrollment.as_slice())?;
    } else {
        l::write(&path, &enrollment)?;
    }
    l::write(
        &root.join("bootstrap-ready"),
        b"S23_ORIGINAL_BOOTSTRAP_AUTHENTICATED\n",
    )
}
fn check_cold_bootstrap(root: &Path, bootstrap: &b::Bootstrap, existing: bool) -> Result<()> {
    let check = |name: &str, expected: &[u8]| {
        let path = root.join(name);
        if existing {
            l::need(l::read(&path, expected.len())?.as_slice() == expected)
        } else {
            l::need(!present(&path)?)
        }
    };
    for (slot, config) in bootstrap.configs.iter().enumerate() {
        check(
            &format!("gateway-{slot}.config"),
            &config.encode().map_err(|_| Error::Denied)?,
        )?;
    }
    check("service-directory", &bootstrap.directory)?;
    check("enrollment", &bootstrap.original_enrollment()?)?;
    check("bootstrap-ready", b"S23_ORIGINAL_BOOTSTRAP_AUTHENTICATED\n")
}
fn cold_existing_mode(root: &Path, state_present: bool, helper_present: bool) -> Result<bool> {
    l::need(!state_present || (selected_cold_root(3, root) && helper_present))?;
    Ok(state_present)
}
fn fresh(r: &mut l::Cursor<'_>, root: &Path, selected: bool) -> Result<Driver> {
    let originals_paths = [r.path()?, r.path()?];
    let clock = r.path()?;
    let backend = r.path()?;
    let recipient_backend = r.path()?;
    let worker = executable(r)?;
    let owner_helper = executable(r)?;
    let socks = r.path()?;
    let onion = std::str::from_utf8(r.blob(62)?)
        .map_err(|_| Error::Invalid)?
        .to_owned();
    let engine = r.array()?;
    let native_key = r.array()?;
    let operator = if selected { Some(r.path()?) } else { None };
    r.end()?;
    if let Some(operator) = &operator {
        selected_operator(root, operator)?;
        l::need(
            matches!(std::fs::symlink_metadata(operator.join(OPERATOR_ISSUER)),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound),
        )?;
    }
    g::routes::validate_onion(&onion).map_err(|_| Error::Denied)?;
    let originals = [
        l::read(&originals_paths[0], 160)?.to_vec(),
        l::read(&originals_paths[1], 160)?.to_vec(),
    ];
    l::need(
        originals.iter().all(|bytes| bytes.len() == 160)
            && originals[0][..128] == originals[1][..128]
            && originals[0] != originals[1],
    )?;
    let network = originals[0][..32].try_into().map_err(|_| Error::Invalid)?;
    let sessions = [l::random()?, l::random()?];
    let seeds = [Zeroizing::new(l::random()?), Zeroizing::new(l::random()?)];
    let provision = |slot: usize, delivery: bool| -> Result<l::Original> {
        l::provision_s18_capacity_domain(
            &root.join(["sa", "ra", "sb", "rb"][slot]),
            network,
            sessions[usize::from(delivery)],
            &clock,
            &seeds[PROVIDER_SEED_DOMAIN[slot]],
            delivery,
            w::Capacity::S18LabV1,
        )
    };
    let a = provision(0, false)?;
    let ar = provision(1, true)?;
    let other = provision(2, false)?;
    let br = provision(3, true)?;
    drop(seeds);
    // The unchanged directory requires four distinct service identities. A/B
    // host the four active namespaces; independently provisioned C/D retain
    // genuine bounded original configurations, without listeners, selected
    // routes, provider plans or any financial operation in this scenario.
    let mut standbys = Vec::new();
    for name in ["sc", "sd"] {
        let seed = Zeroizing::new(l::random()?);
        standbys.push(l::provision_s18_capacity_domain(
            &root.join(name),
            network,
            l::random()?,
            &clock,
            &seed,
            false,
            w::Capacity::S18LabV1,
        )?);
    }
    let standbys: [l::Original; 2] = standbys.try_into().map_err(|_| Error::Invalid)?;
    let mut endpoints: [PathBuf; 4] =
        std::array::from_fn(|slot| root.join(format!("g{slot}/m.sock")));
    for endpoint in &mut endpoints {
        private_dir(endpoint.parent().ok_or(Error::Denied)?)?;
    }
    let driver = assemble_driver_with_endpoints(
        root,
        originals_paths[0].clone(),
        clock.clone(),
        backend,
        worker.0,
        worker.1,
        originals,
        a,
        ar,
        other,
        br,
        [l::random()?, l::random()?],
        Some(endpoints),
    )?;
    // Keep the established PNDRS17EN and complete-protection verifier contract:
    // both owner scopes in each domain use that domain's enrolled service key.
    // Check the actual assembled bytes before contacts or original sealing.
    shared_service_enrollment(&l::read(&root.join("enrollment"), 16384)?)?;
    // Real contact issuers bind original bundles to this exact new service
    // enrollment. No placeholder root is accepted or retrofitted after sealing.
    l::write(
        &root.join("enrollment-ready"),
        b"S23_ORIGINAL_SERVICE_ENROLLMENT_READY\n",
    )?;
    let contact_paths = [
        root.join("sender-contact/independent-root.bin"),
        root.join("recipient-contact/independent-root.bin"),
    ];
    let contact_deadline = Instant::now() + Duration::from_secs(900);
    while !contact_paths.iter().all(|path| {
        std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() == 32)
    }) {
        if Instant::now() >= contact_deadline || STOP.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let contact_roots = [
        l::read(&contact_paths[0], 32)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
        l::read(&contact_paths[1], 32)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    ];
    let kit = s19::encode_original(&driver)?;
    let info = b::original_info(&kit)?;
    let seed = Zeroizing::new(l::random()?);
    if let Some(operator) = &operator {
        // Existing owner-private create-new + file/directory fsync primitive.
        // The OPERATOR directory is a separate coordinator-only mount and is
        // never put in Bootstrap, Driver, wallets, providers or cold inputs.
        l::write(&operator.join(OPERATOR_ISSUER), seed.as_slice())?;
    }
    let authority = SigningKey::from_bytes(&seed);
    let (start, end) = authority_window(time()?, selected)?;
    let (binding, manifest) = original_manifest(
        &info, &kit, &authority, &onion, engine, native_key, start, end,
    )?;
    let digest = g::routes::signed_digest(&manifest).map_err(|_| Error::Invalid)?;
    let configs = (0..4)
        .map(|slot| g::Config {
            policy: g::routes::Policy::PrivateTorV1,
            binding: binding.clone(),
            expected_manifest_digest: digest,
            manifest: manifest.clone(),
            service_key: info.services[slot].1,
            alias: b::PROVIDER_ALIASES[slot].to_owned(),
            socks_socket: socks.clone(),
            listen_socket: info.services[slot].0.clone(),
            capacity: w::Capacity::S18LabV1,
            handshake_timeout: Duration::from_secs(90),
            request_timeout: Duration::from_secs(90),
            service_timeout: Duration::from_secs(6 * 3600),
            max_connections: 10000,
        })
        .collect();
    let logical_now = u64::from_be_bytes(
        l::read(&clock, 8)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?,
    );
    let bootstrap = b::Bootstrap::new(
        engine,
        native_key,
        contact_roots,
        [1, 1],
        &kit,
        configs,
        directory(
            &info,
            &driver,
            &standbys,
            logical_now,
            &authority,
            start,
            end,
        )?,
    )?;
    if let Some(operator) = &operator {
        checked_operator_authority(root, operator, &bootstrap)?;
    }
    let payload = bootstrap.encode()?;
    let payload_path = root.join("original-payload");
    let carrier_path = root.join("original-transport-kit");
    let opened_path = root.join("original-opened");
    l::write(&payload_path, &payload)?;
    helper(
        root,
        "seal-original",
        &owner_helper,
        1,
        [
            &originals_paths[0],
            &driver.owner_backend,
            &payload_path,
            &carrier_path,
        ],
    )?;
    helper(
        root,
        "check-original",
        &owner_helper,
        2,
        [
            &originals_paths[0],
            &driver.owner_backend,
            &carrier_path,
            &opened_path,
        ],
    )?;
    l::need(l::read(&opened_path, b::MAX_BYTES)?.as_slice() == payload.as_slice())?;
    let recipient_payload = bootstrap.recipient_payload()?;
    let recipient_payload_path = root.join("original-recipient-payload");
    let recipient_carrier_path = root.join("original-recipient-transport-kit");
    let recipient_opened_path = root.join("original-recipient-opened");
    l::write(&recipient_payload_path, &recipient_payload)?;
    helper(
        root,
        "seal-recipient",
        &owner_helper,
        1,
        [
            &originals_paths[1],
            &recipient_backend,
            &recipient_payload_path,
            &recipient_carrier_path,
        ],
    )?;
    helper(
        root,
        "check-recipient",
        &owner_helper,
        2,
        [
            &originals_paths[1],
            &recipient_backend,
            &recipient_carrier_path,
            &recipient_opened_path,
        ],
    )?;
    l::need(
        l::read(&recipient_opened_path, b::MAX_BYTES)?.as_slice() == recipient_payload.as_slice(),
    )?;
    // The provider plans contain backend roots only. Gateways never receive them.
    for (group, paths) in [
        [root.join("sa"), root.join("ra")],
        [root.join("sb"), root.join("rb")],
    ]
    .into_iter()
    .enumerate()
    {
        let mut plan = super::TAG.to_vec();
        plan.push(2);
        for path in [&paths[0], &paths[1], &clock] {
            path_blob(&mut plan, path)?;
        }
        l::write(&root.join(format!("provider-{group}.plan")), &plan)?;
    }
    publish_bootstrap(root, &bootstrap)?;
    Ok(driver)
}
fn cold(r: &mut l::Cursor<'_>, root: &Path) -> Result<Driver> {
    let original = r.path()?;
    let backend = r.path()?;
    let clock = r.path()?;
    let worker = executable(r)?;
    let owner_helper = executable(r)?;
    let carrier = r.path()?;
    r.end()?;
    let opened = root.join("original-opened");
    let state = root.join("state");
    let existing = cold_existing_mode(
        root,
        present(&state)?,
        present(&root.join("open-original.plan"))?,
    )?;
    open_cold_original(
        root,
        &owner_helper,
        [&original, &backend, &carrier, &opened],
    )?;
    let bootstrap = b::Bootstrap::decode(&l::read(&opened, b::MAX_BYTES)?)?;
    l::need(l::read(&original, 160)?.as_slice() == bootstrap.info()?.sender.original)?;
    check_cold_bootstrap(root, &bootstrap, existing)?;
    if existing {
        // Refuse a partial construction before any loader may fill absent DATA
        // leaves. Recovery resumes the original session, never an empty reset.
        for path in [&state, &state.join("send"), &state.join("recv")] {
            pndr_mailbox::private_root(path)?;
        }
        l::need(
            l::read(&state.join("original-kit-binding"), 32)?.as_slice()
                == p::hash(bootstrap.original_kit(), &Metrics::default())
                && l::read(&state.join("original"), 160)?.as_slice()
                    == bootstrap.info()?.sender.original,
        )?;
    } else {
        private_dir(&state)?;
    }
    let driver = s19::load_original_bytes(
        bootstrap.original_kit(),
        &state,
        backend,
        clock,
        &worker.0,
        worker.1,
        existing,
    )?;
    if !existing {
        publish_bootstrap(root, &bootstrap)?;
    }
    Ok(driver)
}
fn check_retained_writer_context(
    enrollment: &j::Enrollment,
    fields: &j::CapabilityFields,
    saved: &[u8],
) -> Result<()> {
    let expected = j::CapabilityFields {
        namespace: enrollment.namespace,
        account: enrollment.account,
        policy: enrollment.policy,
        lane: enrollment.lane.lane,
        config: enrollment.lane.config,
        grant: enrollment.lane.writer_grant,
        session: enrollment.lane.writer_session,
        generation: enrollment.lane.writer_generation,
        right: j::WRITER,
    };
    let mut context = expected.generation.to_be_bytes().to_vec();
    context.extend(expected.session);
    l::need(*fields == expected && saved == context)
}
fn retained_sender_writer(
    root: &Path,
    clock: &Path,
    service: &Service,
    context: &[u8],
) -> Result<j::Capability12> {
    retained_sender_writer_open(root, clock, service, context).map(|(writer, _store)| writer)
}
fn retained_sender_writer_open(
    root: &Path,
    clock: &Path,
    service: &Service,
    context: &[u8],
) -> Result<(j::Capability12, Store)> {
    let metrics = Arc::new(Metrics::default());
    let store = Store::open_with_clock(
        root,
        Arc::clone(&metrics),
        Arc::new(l::LogicalClock(clock.to_owned())),
    )?;
    l::need(
        store.enrollment12()?.encode() == service.enrollment.encode()
            && store.pin().public_key() == service.catalog.pin().public_key()
            && store.publication_capacity()? == w::Capacity::S18LabV1,
    )?;
    // Read the bounded existing journal wrapper. Store::open already verified
    // this exact persisted configuration against its original seed and ledger.
    // Parse its retained signed credentials; never import a seed or sign a cap.
    let raw = l::read(&root.join("config"), j::MAX_CONFIG12)?;
    let mut r = l::Cursor::new(&raw);
    r.tag(b"PNDRJ12F\x01")?;
    r.blob(j::MAX_CONFIG12)?;
    let section = r.blob(444 + 3 * j::CAP_LEN12)?;
    r.end()?;
    l::need(section.len() == 444 + 3 * j::CAP_LEN12)?;
    let enrollment = j::Enrollment::parse(&section[..444], &store.pin(), &metrics)?;
    l::need(enrollment.encode() == service.enrollment.encode())?;
    let writer = j::Capability12::parse(&section[444..444 + j::CAP_LEN12], &store.pin(), &metrics)?;
    l::need(
        section[444 + j::CAP_LEN12..444 + 2 * j::CAP_LEN12] == *service.read.bytes()
            && section[444 + 2 * j::CAP_LEN12..] == *service.recovery.bytes(),
    )?;
    check_retained_writer_context(&enrollment, writer.fields(), context)?;
    for capability in [&writer, &service.read, &service.recovery] {
        store.authorize12(capability)?;
    }
    store.authorize(service.catalog.read(), 2)?;
    store.authorize_catalog_access(service.catalog.discover().bytes(), c::Access::Discover)?;
    for capability in &service.puts {
        store.authorize(capability, 1)?;
    }
    for permission in &service.funded {
        store.authorize10(permission)?;
    }
    l::need(l::read(&root.join("config"), j::MAX_CONFIG12)?.as_slice() == raw.as_slice())?;
    Ok((writer, store))
}
fn retained_read_kit(services: [&Service; 2]) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(b"PNDRS17RK\x01".to_vec());
    for service in services {
        path_blob(&mut out, &service.endpoint)?;
        let e = &service.catalog;
        for id in [
            e.pin().network(),
            e.pin().public_key(),
            e.namespace(),
            e.catalog(),
            e.config_digest(),
            e.account(),
            e.policy(),
        ] {
            out.extend(id);
        }
        out.extend(e.max_events().to_be_bytes());
        out.extend(e.generation().to_be_bytes());
        out.extend(e.discover().bytes());
        out.extend(e.read().bytes());
    }
    Ok(out)
}
fn retained_original_file(path: &Path, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
    use std::os::unix::fs::MetadataExt;
    l::need(l::is_s23_path(path))?;
    pndr_mailbox::private_root(path.parent().ok_or(Error::Denied)?)?;
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::StorageUnavailable)?;
    let meta = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    l::need(
        meta.is_file()
            && meta.uid() == unsafe { libc::geteuid() }
            && matches!(meta.mode() & 0o777, 0o400 | 0o600)
            && meta.nlink() == 1
            && meta.len() <= maximum as u64,
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    file.take(maximum as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Error::StorageUnavailable)?;
    l::need(raw.len() <= maximum)?;
    Ok(raw)
}
fn retained_work_names_allowed(
    post_bootstrap: bool,
    send: &[std::ffi::OsString],
    recv: &[std::ffi::OsString],
) -> bool {
    recv.is_empty()
        && if post_bootstrap {
            (1..=2).contains(&send.len())
                && send
                    .iter()
                    .filter(|name| name.as_os_str() == std::ffi::OsStr::new("native-1"))
                    .count()
                    == 1
                && send.iter().all(|name| {
                    name.as_os_str() == std::ffi::OsStr::new("native-1") || discovery_name(name)
                })
        } else {
            send.is_empty()
        }
}

fn discovery_name(name: &std::ffi::OsStr) -> bool {
    name.to_str()
        .and_then(|name| name.strip_prefix("discovery-"))
        .is_some_and(|suffix| {
            suffix.len() == 64
                && suffix
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        })
}

fn retained_directory_entries(path: &Path, maximum: usize) -> Result<Vec<std::ffi::OsString>> {
    use std::os::unix::fs::MetadataExt;
    // Open actual parents, not a caller's filtered list or synthetic sandbox
    // parent. private_root rejects symlinks without creating directories.
    let directory = pndr_mailbox::private_root(path)?;
    l::need(
        directory
            .metadata()
            .map_err(|_| Error::StorageUnavailable)?
            .mode()
            & 0o7777
            == 0o700,
    )?;
    let mut entries = Vec::new();
    for entry in std::fs::read_dir(path)
        .map_err(|_| Error::StorageUnavailable)?
        .take(maximum + 1)
    {
        entries.push(entry.map_err(|_| Error::StorageUnavailable)?.file_name());
    }
    l::need(entries.len() <= maximum)?;
    entries.sort();
    Ok(entries)
}

fn retained_work_layout(root: &Path, post_bootstrap: bool) -> Result<Option<PathBuf>> {
    let send = retained_directory_entries(&root.join("send"), if post_bootstrap { 2 } else { 0 })?;
    let recv = retained_directory_entries(&root.join("recv"), 0)?;
    l::need(retained_work_names_allowed(post_bootstrap, &send, &recv))?;
    if post_bootstrap {
        pndr_mailbox::private_root(&root.join("send/native-1"))?;
    }
    Ok(send
        .iter()
        .find(|name| discovery_name(name))
        .map(|name| root.join("send").join(name)))
}

struct RetainedWorkLayout {
    discoveries: Vec<PathBuf>,
    postupload: bool,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RetainedVersion {
    Original,
    OutageGuarded,
    UploadAck,
    DescriptorRetry,
    RescueUpload,
    RescueComplete,
    RescueSelected2,
    RescueSelected3,
    RescueSelected4,
    RescueGated5,
    RescueGated6,
}

fn retained_ready_marker(post_bootstrap: bool, version: RetainedVersion) -> &'static [u8] {
    match version {
        RetainedVersion::RescueUpload => b"S23_RESCUE_RETAINED_UPLOAD_COORDINATOR_READY\n",
        RetainedVersion::RescueComplete => b"S23_RESCUE_COMPLETE_PROTECTION_COORDINATOR_READY\n",
        RetainedVersion::RescueSelected2 => b"S23_RESCUE_SELECTED_HISTORY_COORDINATOR_READY\n",
        RetainedVersion::RescueSelected3 => b"S23_RESCUE_SELECTED_HISTORY3_COORDINATOR_READY\n",
        RetainedVersion::RescueSelected4 => b"S23_RESCUE_SELECTED_HISTORY4_COORDINATOR_READY\n",
        RetainedVersion::RescueGated5 => b"S23_GATED_SELECTED5_COORDINATOR_READY\n",
        RetainedVersion::RescueGated6 => b"S23_GATED_SELECTED6_COORDINATOR_READY\n",
        RetainedVersion::DescriptorRetry => {
            b"S23_RETAINED_DESCRIPTOR_RETRY_COORDINATOR_AUTHENTICATED\n"
        }
        RetainedVersion::UploadAck => b"S23_RETAINED_UPLOAD_ACK_COORDINATOR_AUTHENTICATED\n",
        RetainedVersion::OutageGuarded => {
            b"S23_RETAINED_OUTAGE_GUARDED_COORDINATOR_AUTHENTICATED\n"
        }
        RetainedVersion::Original if post_bootstrap => {
            b"S23_RETAINED_POSTBOOTSTRAP_COORDINATOR_AUTHENTICATED\n"
        }
        RetainedVersion::Original => b"S23_RETAINED_COORDINATOR_AUTHENTICATED\n",
    }
}

fn retained_bootstrap_layout(
    root: &Path,
    post_bootstrap: bool,
    version: RetainedVersion,
) -> Result<RetainedWorkLayout> {
    if version == RetainedVersion::RescueUpload {
        return retained_upload::layout(root, post_bootstrap);
    }
    if version == RetainedVersion::RescueGated6 {
        l::need(post_bootstrap)?;
        return retained_upload::gated6_layout(root);
    }
    if version == RetainedVersion::RescueGated5 {
        l::need(post_bootstrap)?;
        return retained_upload::gated5_layout(root);
    }
    if version == RetainedVersion::RescueSelected4 {
        l::need(post_bootstrap)?;
        return retained_upload::selected4_layout(root);
    }
    if version == RetainedVersion::RescueSelected3 {
        return retained_upload::selected3_layout(root, post_bootstrap);
    }
    if matches!(
        version,
        RetainedVersion::RescueComplete | RetainedVersion::RescueSelected2
    ) {
        return retained_upload::complete_layout(root, post_bootstrap);
    }
    l::need(post_bootstrap || version == RetainedVersion::Original)?;
    // Role7/8, role9/10 and role11/12 are distinct exact admissions, not
    // extensions of role5/6 or each other's retained work bounds.
    // Retained discovery is evidence only; no version grants currentness.
    let discoveries = match version {
        RetainedVersion::Original => 2,
        RetainedVersion::OutageGuarded => 3,
        RetainedVersion::UploadAck => 4,
        RetainedVersion::DescriptorRetry => 5,
        RetainedVersion::RescueUpload => return Err(Error::Denied),
        RetainedVersion::RescueComplete => return Err(Error::Denied),
        RetainedVersion::RescueSelected2
        | RetainedVersion::RescueSelected3
        | RetainedVersion::RescueSelected4
        | RetainedVersion::RescueGated5
        | RetainedVersion::RescueGated6 => {
            return Err(Error::Denied);
        }
    };
    let send = retained_directory_entries(
        &root.join("send"),
        if post_bootstrap { discoveries + 2 } else { 0 },
    )?;
    let recv = retained_directory_entries(&root.join("recv"), if post_bootstrap { 1 } else { 0 })?;
    let admitted = std::ffi::OsStr::new("admitted-delivery");
    let postupload = post_bootstrap
        && send.len() == discoveries + 2
        && send
            .iter()
            .filter(|name| name.as_os_str() == std::ffi::OsStr::new("native-1"))
            .count()
            == 1
        && send
            .iter()
            .filter(|name| name.as_os_str() == admitted)
            .count()
            == 1
        && send.iter().filter(|name| discovery_name(name)).count() == discoveries
        && recv == [std::ffi::OsString::from(admitted)];
    if !postupload {
        // The new version requires exactly the retained postupload state; it
        // must not fall back to an earlier or incomplete work layout.
        l::need(version == RetainedVersion::Original)?;
        // Preserve role4's empty layout and role5's original preupload layout.
        let discovery = retained_work_layout(root, post_bootstrap)?;
        return Ok(RetainedWorkLayout {
            discoveries: discovery.into_iter().collect(),
            postupload: false,
        });
    }
    pndr_mailbox::private_root(&root.join("send/native-1"))?;
    Ok(RetainedWorkLayout {
        discoveries: send
            .iter()
            .filter(|name| discovery_name(name))
            .map(|name| root.join("send").join(name))
            .collect(),
        postupload: true,
    })
}

// Only the selected original rescue can enter the exact failed-publication
// continuation. This runs after body parsing but before serial increment,
// directory creation, owner encryption or any archive deposit.
pub(super) fn resume_retained_native2(
    driver: &mut Driver,
    binding: &w::NativeBinding,
    descriptor: &[u8],
    archive: &[u8],
) -> Option<Result<Vec<u8>>> {
    let selected = Path::new(l::PRIVATE_S23).join("rescue-01/p/send");
    if driver.sender.work != selected {
        return None;
    }
    match std::fs::symlink_metadata(selected.join("native-2")) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => Some(Err(Error::StorageUnavailable)),
        Ok(_) if driver.publication_serial == 1 => Some(retained_upload::resume_native2(
            driver, binding, descriptor, archive,
        )),
        Ok(_) => {
            let result = (|| {
                let saved = checked(w::Statement::parse_for_capacity(
                    &retained_evidence_file(
                        &selected.join("native-2/statement"),
                        driver.sender.pair.capacity.max_statement(),
                        None,
                    )?,
                    driver.sender.pair.capacity,
                ))?;
                l::need(saved.native.head != binding.head)
            })();
            match result {
                Ok(()) => None,
                Err(error) => Some(Err(error)),
            }
        }
    }
}

fn retained_discovery_file(path: &Path, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
    retained_evidence_file(path, maximum, None)
}

fn retained_evidence_file(
    path: &Path,
    maximum: usize,
    aliases: Option<&mut std::collections::BTreeSet<(u64, u64)>>,
) -> Result<Zeroizing<Vec<u8>>> {
    use std::os::unix::fs::MetadataExt;
    pndr_mailbox::private_root(path.parent().ok_or(Error::Invalid)?)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|error| {
            eprintln!(
                "S23_RETAINED_FILE_FAILURE stage=OPEN errno={}",
                error.raw_os_error().unwrap_or(0)
            );
            Error::StorageUnavailable
        })?;
    let before = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    l::need(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.mode() & 0o7777 == 0o600
            && before.nlink() == 1
            && before.len() <= maximum as u64,
    )?;
    let mut raw = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Error::StorageUnavailable)?;
    let after = file.metadata().map_err(|_| Error::StorageUnavailable)?;
    let named = std::fs::symlink_metadata(path).map_err(|_| Error::StorageUnavailable)?;
    let identity = |m: &std::fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.mode(),
            m.uid(),
            m.nlink(),
            m.len(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    l::need(
        raw.len() as u64 == before.len()
            && identity(&before) == identity(&after)
            && identity(&before) == identity(&named),
    )?;
    if let Some(aliases) = aliases {
        l::need(aliases.insert((before.dev(), before.ino())))?;
    }
    Ok(raw)
}

fn retained_admission_names(batch: usize) -> Vec<std::ffi::OsString> {
    let mut names = Vec::new();
    for domain in 0..2 {
        for slot in 0..3 {
            for prefix in ["request", "admission", "receipt"] {
                names.push(std::ffi::OsString::from(format!(
                    "{prefix}-{domain}-{slot:02}"
                )));
            }
        }
        for prefix in ["set", "set-time", "expected", "protected"] {
            names.push(std::ffi::OsString::from(format!(
                "{prefix}-{domain}-{batch}"
            )));
        }
    }
    names.sort();
    names
}

fn retained_admission_scope(
    dir: &Path,
    batch: usize,
    enrollments: [&c::Enrollment; 2],
    puts: [p::Id; 2],
    sponsors: [p::Id; 2],
    aliases: &mut std::collections::BTreeSet<(u64, u64)>,
) -> Result<[Upload; 2]> {
    l::need(retained_directory_entries(dir, 26)? == retained_admission_names(batch))?;
    let metrics = Metrics::default();
    let mut uploads: [Upload; 2] = std::array::from_fn(|_| Upload {
        members: vec![],
        sets: vec![],
        receipts: vec![],
    });
    for domain in 0..2 {
        let enrollment = enrollments[domain];
        let mut read = |name: String, size: usize| -> Result<Zeroizing<Vec<u8>>> {
            let raw = retained_evidence_file(&dir.join(name), size, Some(aliases))?;
            l::need(raw.len() == size)?;
            Ok(raw)
        };
        let set: p::Id = read(format!("set-{domain}-{batch}"), 32)?
            .as_slice()
            .try_into()
            .map_err(|_| Error::Invalid)?;
        let now = u64::from_be_bytes(
            read(format!("set-time-{domain}-{batch}"), 8)?
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid)?,
        );
        let until = now
            .checked_add(80)
            .filter(|until| now > 0 && *until <= 1000)
            .ok_or(Error::Invalid)?;
        let mut requests = std::collections::BTreeSet::new();
        for slot in 0..3 {
            let request: p::Id = read(format!("request-{domain}-{slot:02}"), 32)?
                .as_slice()
                .try_into()
                .map_err(|_| Error::Invalid)?;
            let admission = u64::from_be_bytes(
                read(format!("admission-{domain}-{slot:02}"), 8)?
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Invalid)?,
            );
            // Exact retained op18 fixture uses one unchanged logical time.
            // Receipt has no admission timestamp: only Protected signs time.
            l::need(admission == now && requests.insert(request))?;
            let raw = read(format!("receipt-{domain}-{slot:02}"), p::RECEIPT_LEN)?;
            let receipt = p::Receipt::verify(
                &raw,
                enrollment.pin(),
                enrollment.namespace(),
                &request,
                &metrics,
            )?;
            let fields = receipt.fields();
            l::need(
                fields.put_grant == puts[domain]
                    && fields.put_request == request
                    && fields.generation == 1,
            )?;
            uploads[domain]
                .members
                .push(a::Association::from_receipt(&receipt));
        }
        uploads[domain].members.sort_by_key(|member| member.object);
        let units = a::set_units(&uploads[domain].members)?;
        let fields = a::ProtectedFields {
            namespace: *enrollment.namespace(),
            account: *enrollment.account(),
            policy: *enrollment.policy(),
            original_grant: sponsors[domain],
            original_request: set,
            operation_grant: sponsors[domain],
            operation_request: set,
            previous: [0; 32],
            generation: 1,
            admitted_at: now,
            recorded_at: now,
            until,
            charge: a::cost(units, now, until)?,
            units,
            step: 0,
            members: uploads[domain].members.clone(),
        };
        let expected = read(format!("expected-{domain}-{batch}"), 801)?;
        l::need(expected.as_slice() == fields.expected_body(enrollment.pin())?.as_slice())?;
        let protected = read(format!("protected-{domain}-{batch}"), 865)?;
        a::Protected::verify(&protected, enrollment.pin(), &fields, &metrics)?;
        let mut reference = [0; 64];
        reference[..32].copy_from_slice(&sponsors[domain]);
        reference[32..].copy_from_slice(&set);
        uploads[domain].sets.push(reference);
        uploads[domain]
            .receipts
            .push((expected.to_vec(), protected.to_vec()));
    }
    Ok(uploads)
}

fn retained_admissions(
    root: &Path,
    senders: [&Service; 2],
    recipients: [&delivery::DeliveryService; 2],
) -> Result<[Upload; 4]> {
    let mut aliases = std::collections::BTreeSet::new();
    let sender_puts = [senders[0].puts[0].grant().id, senders[1].puts[0].grant().id];
    let mut sponsors = [[0; 32]; 2];
    for domain in 0..2 {
        sponsors[domain] = senders[domain]
            .funded
            .iter()
            .find(|permission| {
                permission.fields().right == 2 && permission.fields().stage == sender_puts[domain]
            })
            .ok_or(Error::Denied)?
            .fields()
            .grant;
    }
    let sender = retained_admission_scope(
        &root.join("send/admitted-delivery"),
        3,
        [&senders[0].catalog, &senders[1].catalog],
        sender_puts,
        sponsors,
        &mut aliases,
    )?;
    let recipient = retained_admission_scope(
        &root.join("recv/admitted-delivery"),
        0,
        [&recipients[0].catalog, &recipients[1].catalog],
        [recipients[0].put.grant().id, recipients[1].put.grant().id],
        [
            recipients[0].sponsor.fields().grant,
            recipients[1].sponsor.fields().grant,
        ],
        &mut aliases,
    )?;
    l::need(aliases.len() == 52)?;
    let [sa, sb] = sender;
    let [ra, rb] = recipient;
    Ok([ra, sa, rb, sb])
}

fn check_retained_discovery(
    dir: &Path,
    native_dir: &Path,
    original: &Path,
    backend: &Path,
    authenticated_statement: &[u8],
    capacity: w::Capacity,
) -> Result<()> {
    l::need(
        discovery_name(dir.file_name().ok_or(Error::Invalid)?)
            && dir.parent() == native_dir.parent(),
    )?;
    let expected = |names: &[&str]| {
        let mut names = names
            .iter()
            .map(|name| std::ffi::OsString::from(*name))
            .collect::<Vec<_>>();
        names.sort();
        names
    };
    l::need(
        retained_directory_entries(dir, 3)? == expected(&["control-0", "intent-0", "owner-0"]),
    )?;
    let owner = dir.join("owner-0");
    l::need(
        retained_directory_entries(&owner, 4)?
            == expected(&[
                "owner-5.request",
                "owner-5.stdout",
                "owner-5.stderr",
                "owner-5.exit",
            ]),
    )?;
    let control = retained_discovery_file(&dir.join("control-0"), 65536)?;
    let intent = retained_discovery_file(&dir.join("intent-0"), capacity.max_statement())?;
    l::need(
        control.as_slice()
            == retained_discovery_file(&native_dir.join("control"), 65536)?.as_slice()
            && intent.as_slice()
                == retained_discovery_file(&native_dir.join("intent"), capacity.max_statement())?
                    .as_slice(),
    )?;
    // These plaintext bytes are evidence only. Bind every Intent field back to
    // the already authenticated original certificate; do not activate from it.
    let statement = checked(w::Statement::parse_for_capacity(
        authenticated_statement,
        capacity,
    ))?;
    let intent = checked(w::Intent::parse_for_capacity(&intent, capacity))?;
    let finished = checked(intent.finish(statement.intents))?;
    l::need(checked(finished.encode())?.as_slice() == authenticated_statement)?;
    let mut request = b"PNDRS17A\x02".to_vec();
    request.push(5);
    for path in [
        original,
        backend,
        &dir.join("control-0"),
        &dir.join("intent-0"),
    ] {
        path_blob(&mut request, path)?;
    }
    l::need(
        request.len() <= 4026
            && retained_discovery_file(&owner.join("owner-5.request"), 4026)?.as_slice()
                == request.as_slice()
            && retained_discovery_file(&owner.join("owner-5.stdout"), 4096)?.as_slice()
                == b"S17_ARCHIVE_OWNER_COMPLETE=5\n"
            && retained_discovery_file(&owner.join("owner-5.stderr"), 0)?.is_empty(),
    )?;
    // Elapsed time is non-authorizing DATA. Preserve the maintained decoder's
    // exact status0/timeout0 checks without inventing a stricter elapsed bound.
    child_exit_success(&retained_discovery_file(&owner.join("owner-5.exit"), 32)?)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum DiscoveryState {
    Pending,
    Failed,
    Ready,
}

struct RetainedPostBootstrap {
    version: RetainedVersion,
    statement: Vec<u8>,
    copies: Vec<(u8, p::Id, usize)>,
    state: DiscoveryState,
    postupload: Option<[Upload; 4]>,
    rescue: Option<retained_upload::Cache>,
}

fn check_bootstrap_statement(
    pair: &w::Pair,
    statement: &w::Statement,
    context: &[u8],
) -> Result<()> {
    l::need(
        context.len() == 40
            && context[..8] == 1u64.to_be_bytes()
            && statement.capacity == pair.capacity
            && statement.pair == checked(pair.identity())?
            && statement.kind == w::PUBLISH
            && statement.generation == 1
            && statement.session == context[8..]
            && statement.native.parent == [0; 32]
            && statement.native.command_kind == 3,
    )
}

fn check_bootstrap_content(
    statement: &w::Statement,
    archive: &[u8],
    blobs: &[(u8, &[u8])],
) -> Result<Vec<(u8, p::Id, usize)>> {
    // Native archive and mailbox object digests are plain SHA-256. Publication
    // statement/record identities use a different, domain-separated digest;
    // substituting wire::digest here rejects authentic producer bytes.
    let metrics = Metrics::default();
    l::need(
        !archive.is_empty()
            && !blobs.is_empty()
            && archive.len() as u64 == statement.native.archive_length
            && p::hash(archive, &metrics) == statement.native.archive_digest,
    )?;
    for closure in &statement.closure {
        l::need(closure.members.len() == blobs.len() && closure.root == closure.members[0])?;
        for (member, (_, bytes)) in closure.members.iter().zip(blobs) {
            let association = decode_association(member)?;
            l::need(
                association.length as usize == bytes.len()
                    && association.digest == p::hash(bytes, &metrics),
            )?;
        }
    }
    let mut copies = blobs
        .iter()
        .map(|(kind, bytes)| (*kind, p::hash(bytes, &metrics), bytes.len()))
        .collect::<Vec<_>>();
    copies.sort_unstable();
    copies.dedup();
    Ok(copies)
}

fn retained_bootstrap(pair: &w::Pair, dir: &Path, context: &[u8]) -> Result<RetainedPostBootstrap> {
    pndr_mailbox::private_root(dir)?;
    let statement = l::read(&dir.join("statement"), pair.capacity.max_statement())?;
    let transaction = v::Transaction::parse(
        &l::read(&dir.join("committed"), pair.capacity.max_body())?,
        pair,
    )?;
    let committed = certificate(pair, &transaction)?;
    l::need(checked(committed.statement().encode())?.as_slice() == statement.as_slice())?;
    check_bootstrap_statement(pair, committed.statement(), context)?;
    let archive = l::read(&dir.join("archive"), 4 * 1024 * 1024)?;
    let capsule = l::read(&dir.join("capsule"), 5623)?;
    let stream = l::read(&dir.join("stream"), 1_500_000)?;
    let control = l::read(&dir.join("control"), 65536)?;
    l::need(!capsule.is_empty() && !stream.is_empty() && !control.is_empty())?;
    let mut blobs = vec![(0, capsule.as_slice())];
    blobs.extend(stream.chunks(65536).map(|bytes| (1, bytes)));
    blobs.push((2, control.as_slice()));
    // Exact ciphertexts must match the original signed closure in both domains.
    let copies = check_bootstrap_content(committed.statement(), &archive, &blobs)?;
    Ok(RetainedPostBootstrap {
        version: RetainedVersion::Original,
        statement: statement.to_vec(),
        copies,
        state: DiscoveryState::Pending,
        postupload: None,
        rescue: None,
    })
}

/// Explicit offline role6/8/10/12: authenticate the original carrier and the exact
/// retained bootstrap inputs without opening Stores, issuing status/discovery,
/// binding a listener, or reaching any provider/native endpoint.
fn inspect_retained_bootstrap(
    r: &mut l::Cursor<'_>,
    dir: &Path,
    version: RetainedVersion,
) -> Result<()> {
    let original = r.path()?;
    let backend = r.path()?;
    let owner_helper = executable(r)?;
    let carrier = r.path()?;
    let context_path = r.path()?;
    let evidence = r.path()?;
    let rescue_plan = if version == RetainedVersion::RescueComplete {
        Some(retained_upload::Plan::parse_complete(r, false)?)
    } else if version == RetainedVersion::RescueUpload {
        Some(retained_upload::Plan::parse(r, false)?)
    } else {
        None
    };
    r.end()?;
    let send = dir.parent().ok_or(Error::Invalid)?;
    let root = send.parent().ok_or(Error::Invalid)?;
    l::need(
        dir.file_name() == Some(std::ffi::OsStr::new("native-1"))
            && send.file_name() == Some(std::ffi::OsStr::new("send"))
            && context_path == root.join("writer-context")
            && !evidence.starts_with(root)
            && !root.starts_with(&evidence),
    )?;
    pndr_mailbox::private_root(dir)?;
    let layout = retained_bootstrap_layout(root, true, version)?;
    pndr_mailbox::private_root(&evidence)?;
    l::need(
        std::fs::read_dir(&evidence)
            .map_err(|_| Error::StorageUnavailable)?
            .next()
            .is_none(),
    )?;
    let opened = evidence.join("original-opened");
    helper(
        &evidence,
        "inspection-open-original",
        &owner_helper,
        2,
        [&original, &backend, &carrier, &opened],
    )?;
    let bootstrap = b::Bootstrap::decode(&l::read(&opened, b::MAX_BYTES)?)?;
    let info = bootstrap.info()?;
    l::need(retained_original_file(&original, 160)?.as_slice() == info.sender.original)?;
    let context = l::read(&context_path, 40)?;
    let metrics = Metrics::default();
    let mut kit = l::Cursor::new(bootstrap.original_kit());
    kit.tag(b"PNDRS19SK\x01")?;
    let sender = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let recipient = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    l::need(checked(sender.encode())? == checked(info.sender.encode())?)?;
    let mut services = Vec::new();
    let mut recipients = Vec::new();
    for domain in 0..2 {
        kit.array::<32>()?;
        let service = s19::load_sender(&mut kit, &sender, domain, &metrics)?;
        let receiving = s19::load_recipient(&mut kit, &recipient, domain, &metrics)?;
        // Original signed enrollment authenticates the writer context; an
        // independently supplied context file cannot nominate a later epoch.
        let lane = &service.enrollment.lane;
        let mut expected = lane.writer_generation.to_be_bytes().to_vec();
        expected.extend(lane.writer_session);
        l::need(
            lane.writer_generation == 1
                && context.as_slice() == expected.as_slice()
                && service.endpoint == root.join(format!("g{}/m.sock", domain * 2))
                && receiving.endpoint == root.join(format!("g{}/m.sock", domain * 2 + 1)),
        )?;
        services.push(service);
        recipients.push(receiving);
    }
    kit.end()?;
    let gate = retained_bootstrap(&sender, dir, &context)?;
    if let Some(plan) = rescue_plan {
        if version == RetainedVersion::RescueComplete {
            retained_upload::complete_evidence_path(&evidence, false)?;
            for prior in &layout.discoveries {
                check_retained_discovery(
                    prior,
                    dir,
                    &original,
                    &backend,
                    &gate.statement,
                    sender.capacity,
                )?;
            }
        } else {
            retained_upload::evidence_path(&evidence, false)?;
        }
        let cache = retained_upload::inspect(
            root,
            &plan,
            &sender,
            dir,
            [&services[0], &services[1]],
            [&recipients[0], &recipients[1]],
        )?;
        l::write(&evidence.join("inventory.bin"), &cache.inventory)?;
        let marker: &[u8] = if version == RetainedVersion::RescueComplete {
            b"S23_RESCUE_COMPLETE_PROTECTION_INSPECTION_PASS\n"
        } else {
            b"S23_RESCUE_RETAINED_UPLOAD_INSPECTION_PASS\n"
        };
        l::write(&evidence.join("inspection-complete"), marker)?;
        print!(
            "{}",
            std::str::from_utf8(marker).map_err(|_| Error::Invalid)?
        );
        return Ok(());
    }
    for prior in &layout.discoveries {
        check_retained_discovery(
            prior,
            dir,
            &original,
            &backend,
            &gate.statement,
            sender.capacity,
        )?;
    }
    if layout.postupload {
        check_postupload_statement(&gate.statement, sender.capacity)?;
        retained_admissions(
            root,
            [&services[0], &services[1]],
            [&recipients[0], &recipients[1]],
        )?;
    }
    let pass: &[u8] = if version == RetainedVersion::DescriptorRetry {
        b"S23_RETAINED_BOOTSTRAP_CONTENT_INSPECTION PASS archive=true closures=2 retained_discovery_layout=true admission_files=52 discoveries=5 mode=descriptor_retry current_authority=NOT_CHECKED activation=NOT_RUN\n"
    } else if version == RetainedVersion::UploadAck {
        b"S23_RETAINED_BOOTSTRAP_CONTENT_INSPECTION PASS archive=true closures=2 retained_discovery_layout=true admission_files=52 discoveries=4 mode=upload_ack current_authority=NOT_CHECKED activation=NOT_RUN\n"
    } else if version == RetainedVersion::OutageGuarded {
        b"S23_RETAINED_BOOTSTRAP_CONTENT_INSPECTION PASS archive=true closures=2 retained_discovery_layout=true admission_files=52 discoveries=3 mode=outage_guarded current_authority=NOT_CHECKED activation=NOT_RUN\n"
    } else if layout.postupload {
        b"S23_RETAINED_BOOTSTRAP_CONTENT_INSPECTION PASS archive=true closures=2 retained_discovery_layout=true admission_files=52 discoveries=2 current_authority=NOT_CHECKED activation=NOT_RUN\n"
    } else {
        b"S23_RETAINED_BOOTSTRAP_CONTENT_INSPECTION PASS archive=true closures=2 retained_discovery_layout=true current_authority=NOT_CHECKED activation=NOT_RUN\n"
    };
    l::write(&evidence.join("inspection-complete"), pass)?;
    print!("{}", std::str::from_utf8(pass).map_err(|_| Error::Invalid)?);
    Ok(())
}

fn post_bootstrap_operation_allowed(state: DiscoveryState, op: u8, body: &[u8]) -> bool {
    if state != DiscoveryState::Ready {
        return state == DiscoveryState::Pending && op == 32 && body.is_empty();
    }
    match op {
        // Retained serving never grants a FENCE or a second genesis bootstrap. Other
        // publication calls continue only through the maintained checked path.
        3 => w::NativeBinding::parse(body.get(..201).unwrap_or_default())
            .is_ok_and(|binding| binding.parent != [0; 32] && binding.command_kind != 3),
        1 | 2 | 4 | 17..=21 | 23 | 24 | 32 => true,
        _ => false,
    }
}

fn upload_ack_allowed(
    cold: bool,
    selected_fresh: bool,
    gate: Option<&RetainedPostBootstrap>,
) -> bool {
    !cold
        && ((selected_fresh && gate.is_none())
            || gate.is_some_and(|gate| {
                matches!(
                    gate.version,
                    RetainedVersion::UploadAck | RetainedVersion::DescriptorRetry
                ) && gate.state == DiscoveryState::Ready
                    && gate.postupload.is_some()
            }))
}

fn check_bootstrap_discovery(
    gate: &RetainedPostBootstrap,
    driver: &Driver,
    response: &[u8],
) -> Result<()> {
    let pair = &driver.sender.pair;
    let mut r = l::Cursor::new(response);
    r.tag(b"PNDRS19RD\x01")?;
    let current = v::Transaction::parse(r.blob(pair.capacity.max_body())?, pair)?;
    certificate(pair, &current)?;
    l::need(checked(current.statement.encode())? == gate.statement && r.byte()? == 1)?;
    let retained = v::Transaction::parse(r.blob(pair.capacity.max_body())?, pair)?;
    certificate(pair, &retained)?;
    l::need(
        checked(retained.statement.encode())? == gate.statement
            && driver.publication_serial == 1
            && driver.upload.is_some(),
    )?;
    let mut copies = driver
        .native_copies
        .iter()
        .map(|(kind, bytes)| (*kind, p::hash(bytes, &driver.sender.m), bytes.len()))
        .collect::<Vec<_>>();
    copies.sort_unstable();
    l::need(copies == gate.copies)?;
    if let Some(admissions) = &gate.postupload {
        check_postupload_discovery(
            gate,
            driver.upload.as_ref().ok_or(Error::MissingObject)?,
            admissions,
            pair.capacity,
        )?;
    }
    Ok(())
}

fn check_postupload_discovery(
    gate: &RetainedPostBootstrap,
    current: &[Upload; 4],
    admissions: &[Upload; 4],
    capacity: w::Capacity,
) -> Result<()> {
    let statement = check_postupload_statement(&gate.statement, capacity)?;
    for domain in 0..2 {
        for scope in 0..2 {
            let index = domain * 2 + scope;
            let mut members = admissions[index]
                .members
                .iter()
                .map(encode_association)
                .collect::<Vec<_>>();
            let mut sets = admissions[index].sets.clone();
            if scope == 1 {
                members.extend(&statement.closure[domain].members);
                sets.extend(&statement.closure[domain].sets);
            }
            members.sort_unstable();
            sets.sort_unstable();
            // Compare multisets before deduplication: extras and repeated or
            // foreign associations cannot be hidden by count-only checks.
            let mut actual_members = current[index]
                .members
                .iter()
                .map(encode_association)
                .collect::<Vec<_>>();
            let mut actual_sets = current[index].sets.clone();
            actual_members.sort_unstable();
            actual_sets.sort_unstable();
            l::need(
                members.windows(2).all(|w| w[0] != w[1])
                    && sets.windows(2).all(|w| w[0] != w[1])
                    && members == actual_members
                    && sets == actual_sets
                    && current[index].receipts.len() == current[index].sets.len()
                    && admissions[index]
                        .receipts
                        .iter()
                        .all(|receipt| current[index].receipts.contains(receipt)),
            )?;
        }
    }
    Ok(())
}

fn check_postupload_statement(raw: &[u8], capacity: w::Capacity) -> Result<w::Statement> {
    let statement = checked(w::Statement::parse_for_capacity(raw, capacity))?;
    l::need(
        statement
            .closure
            .iter()
            .all(|closure| closure.members.len() == 17 && closure.sets.len() == 3),
    )?;
    Ok(statement)
}

/// Retained roles share original authentication. Role4 requires empty work;
/// role5 admits only the exact committed genesis publication and remains gated
/// until real authenticated remote discovery rebuilds its operational fields.
/// Role7 additionally requires exactly three retained discoveries and all signed
/// delivery receipts, with the same mandatory live discovery gate.
/// Role9 requires exactly four and enables the separate upload-only ACK after
/// that live gate; the ACK cannot authorize protection or financial operations.
/// Role11 retains the same semantics with a distinct exact five-discovery gate.
fn retained_startup_row<T>(
    version: RetainedVersion,
    explicit_diagnostics: bool,
    stage: &str,
    result: &Result<T>,
) -> Option<String> {
    if explicit_diagnostics
        || matches!(
            version,
            RetainedVersion::RescueGated5 | RetainedVersion::RescueGated6
        )
    {
        let code = result.as_ref().err().map_or(0, |error| *error as u8);
        Some(format!("S23_RETAINED_STARTUP stage={stage} code={code}"))
    } else {
        None
    }
}
fn retained_startup<T>(
    version: RetainedVersion,
    explicit_diagnostics: bool,
    stage: &str,
    result: Result<T>,
) -> Result<T> {
    if let Some(row) = retained_startup_row(version, explicit_diagnostics, stage, &result) {
        eprintln!("{row}");
    }
    result
}

struct TerminalRetentionOutcome {
    descriptor: l::S23TerminalRetention,
    descriptor_sha256: p::Id,
    evidence: Option<PathBuf>,
    disposition: &'static str,
    stage: u8,
    error_class: u8,
    actual_calls: Option<u8>,
    before_b_records: usize,
    verified: bool,
    stores: Vec<Store>,
}
impl TerminalRetentionOutcome {
    fn save(&self) -> Result<()> {
        self.save_with(l::s23_terminal_receipt_write)
    }
    fn save_with(&self, write: impl FnOnce(&Path, &[u8]) -> Result<()>) -> Result<()> {
        let Some(evidence) = &self.evidence else {
            return Ok(());
        };
        let logical = match self.disposition {
            "APPLIED" => "true",
            "UNKNOWN" => "null",
            _ => "false",
        };
        let hex = pndr_mailbox::s23_provider_observer::hex;
        let actual_calls = self
            .actual_calls
            .map_or_else(|| "null".to_owned(), |n| n.to_string());
        let names = [
            "authority_before_sha256",
            "inherited_private_resume_sha256",
            "selected6_statement_sha256",
            "selected6_committed_sha256",
            "expected_b_prefix_sha256",
            "pending7_statement_sha256",
            "pending7_descriptor_sha256",
            "pending7_archive_sha256",
        ];
        let mut raw = format!(
            "{{\"schema\":\"cec-pndr-s23-terminal-retention-receipt-v1\",\"attempt_index\":{},\"descriptor_sha256\":\"{}\",\"disposition\":\"{}\",\"stage\":{},\"error_class\":{},\"actual_calls\":{},\"logical_cache_write\":{},\"before_b_records\":{},\"post_current_exact\":{},\"funding_state_unchanged\":{},\"pending7_unchanged\":{},\"post_audit_pass\":{}",
            self.descriptor.attempt_index,
            hex(&self.descriptor_sha256),
            self.disposition,
            self.stage,
            self.error_class,
            actual_calls,
            logical,
            self.before_b_records,
            self.verified,
            self.verified,
            self.verified,
            self.verified
        );
        for (name, pin) in names.iter().zip(&self.descriptor.pins) {
            raw.push_str(&format!(",\"{name}\":\"{}\"", hex(pin)));
        }
        raw.push_str("}\n");
        write(&evidence.join("terminal-retention.json"), raw.as_bytes())
    }
    fn dispatch_with(
        &mut self,
        save: impl Fn(&Self) -> Result<()>,
        action: impl FnOnce() -> Result<()>,
    ) -> Result<()> {
        self.disposition = "UNKNOWN";
        self.stage = 5;
        self.actual_calls = None;
        save(self)?;
        let result = action();
        self.actual_calls = Some(1);
        result?;
        self.stage = 6;
        save(self)
    }
    fn post_ready_marker(&self) -> Result<&'static [u8]> {
        l::need(
            self.verified
                && self.actual_calls == Some(1)
                && self.stage == 7
                && self.error_class == 0
                && matches!(self.disposition, "APPLIED" | "ALREADY_EXACT"),
        )?;
        Ok(b"S23_GATED_SELECTED6_TERMINAL_RETAINED\n")
    }
}

const COMPLETED_TERMINAL_TAG: &[u8] = b"PNDRS23TERM7\x01";
const COMPLETED_TERMINAL_READY: &[u8] = b"S23_GATED_COMPLETED_NATIVE7_TERMINAL_RETAINED\n";

struct CompletedTerminalDescriptor {
    attempt_index: u32,
    output: PathBuf,
    authority_before: p::Id,
    selected: [p::Id; 4],
    expected_b_prefix: p::Id,
    allow_already_exact: bool,
}
fn completed_terminal_descriptor(
    r: &mut l::Cursor<'_>,
    root: &Path,
    mut read: impl FnMut(&Path, usize) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<(CompletedTerminalDescriptor, p::Id)> {
    l::need(root == Path::new(l::PRIVATE_S23).join("rescue-01/p"))?;
    let path = r.path()?;
    let digest = r.array()?;
    let raw = read(&path, 1024)?;
    l::need(l::s23_terminal_sha256(&raw) == digest)?;
    let mut d = l::Cursor::new(&raw);
    d.tag(COMPLETED_TERMINAL_TAG)?;
    let attempt_index = u32::from_be_bytes(d.array()?);
    let output = d.path()?;
    let authority_before = d.array()?;
    let selected = [d.array()?, d.array()?, d.array()?, d.array()?];
    let expected_b_prefix = d.array()?;
    let allow_already_exact = match d.byte()? {
        0 => false,
        1 => true,
        _ => return Err(Error::Invalid),
    };
    d.end()?;
    let control = root.parent().ok_or(Error::Invalid)?.join("control");
    l::need(
        attempt_index > 0
            && authority_before != [0; 32]
            && selected.iter().all(|pin| *pin != [0; 32])
            && expected_b_prefix != [0; 32]
            && path
                == control.join(format!(
                    "storage-recovery-{attempt_index:04}.terminal-retention7.bin"
                ))
            && output
                == control.join(format!(
                    "rescue-provider-storage-recovery-{attempt_index:04}"
                )),
    )?;
    Ok((
        CompletedTerminalDescriptor {
            attempt_index,
            output,
            authority_before,
            selected,
            expected_b_prefix,
            allow_already_exact,
        },
        digest,
    ))
}

fn completed_terminal_precheck(
    pair: &w::Pair,
    descriptor: &CompletedTerminalDescriptor,
    retained: &[u8],
    current_a: &[u8],
    current_b: &[u8],
) -> Result<bool> {
    l::need(l::s23_terminal_sha256(retained) == descriptor.selected[3] && current_a == retained)?;
    let tx = v::Transaction::parse(retained, pair)?;
    l::need(tx.records.len() == 5 && tx.encode()?.as_slice() == retained)?;
    l::need(
        l::s23_terminal_sha256(&checked(tx.statement.encode())?) == descriptor.selected[0]
            && tx.statement.kind == w::PUBLISH
            && tx.statement.native.command_kind == 1,
    )?;
    checked(w::Committed::verify(
        pair,
        tx.statement.clone(),
        std::array::from_fn(|index| tx.records[index].bytes()),
    ))?;
    let prefix = v::Transaction {
        statement: tx.statement.clone(),
        records: tx.records[..4].to_vec(),
    }
    .encode()?;
    l::need(l::s23_terminal_sha256(&prefix) == descriptor.expected_b_prefix)?;
    let b = v::Transaction::parse(current_b, pair)?;
    l::need(b.encode()?.as_slice() == current_b)?;
    if current_b == retained {
        l::need(descriptor.allow_already_exact)?;
        Ok(true)
    } else {
        l::need(current_b == prefix)?;
        Ok(false)
    }
}

struct CompletedTerminalOutcome {
    descriptor: CompletedTerminalDescriptor,
    descriptor_sha256: p::Id,
    evidence: Option<PathBuf>,
    disposition: &'static str,
    stage: u8,
    error_class: u8,
    actual_calls: Option<u8>,
    before_b_records: usize,
    verified: bool,
    stores: Vec<Store>,
}
impl CompletedTerminalOutcome {
    fn save(&self) -> Result<()> {
        let Some(evidence) = &self.evidence else {
            return Ok(());
        };
        let hex = pndr_mailbox::s23_provider_observer::hex;
        let d = &self.descriptor;
        let logical = match self.disposition {
            "APPLIED" => "true",
            "UNKNOWN" => "null",
            _ => "false",
        };
        let calls = self
            .actual_calls
            .map_or_else(|| "null".to_owned(), |n| n.to_string());
        let mut raw = format!(
            "{{\"schema\":\"cec-pndr-s23-completed-tail-retention-outcome-v1\",\"attempt_index\":{},\"attempt_id\":\"storage-recovery-{:04}\",\"output_path\":\"{}\",\"descriptor_sha256\":\"{}\",\"authority_before_sha256\":\"{}\",\"expected_b_prefix_sha256\":\"{}\",\"allow_already_exact\":{},\"disposition\":\"{}\",\"stage\":{},\"error_class\":{},\"actual_calls\":{},\"logical_cache_write\":{},\"before_b_records\":{},\"post_current_exact\":{},\"funding_state_unchanged\":{},\"selected7_unchanged\":{},\"post_audit_pass\":{}",
            d.attempt_index,
            d.attempt_index,
            d.output.display(),
            hex(&self.descriptor_sha256),
            hex(&d.authority_before),
            hex(&d.expected_b_prefix),
            d.allow_already_exact,
            self.disposition,
            self.stage,
            self.error_class,
            calls,
            logical,
            self.before_b_records,
            self.verified,
            self.verified,
            self.verified,
            self.verified
        );
        for (name, pin) in [
            "selected7_statement_sha256",
            "selected7_descriptor_sha256",
            "selected7_archive_sha256",
            "selected7_committed_sha256",
        ]
        .iter()
        .zip(&d.selected)
        {
            raw.push_str(&format!(",\"{name}\":\"{}\"", hex(pin)));
        }
        raw.push_str("}\n");
        l::s23_terminal_receipt_write(&evidence.join("terminal-retention.json"), raw.as_bytes())
    }
}

// Only these two explicit retention roles retain the startup Store handles.
// Ordinary retained roles, including the read-only role36, still close them.
enum RetainedTerminalOutcome<'a> {
    Selected6(&'a mut TerminalRetentionOutcome),
    Selected7(&'a mut CompletedTerminalOutcome),
}
impl RetainedTerminalOutcome<'_> {
    fn opened(&mut self, evidence: &Path) -> Result<()> {
        match self {
            Self::Selected6(outcome) => {
                outcome.evidence = Some(evidence.to_path_buf());
                outcome.stage = 1;
                outcome.save()
            }
            Self::Selected7(outcome) => {
                l::need(outcome.descriptor.output == evidence)?;
                outcome.evidence = Some(evidence.to_path_buf());
                outcome.stage = 1;
                outcome.save()
            }
        }
    }
    fn stores(&mut self) -> &mut Vec<Store> {
        match self {
            Self::Selected6(outcome) => &mut outcome.stores,
            Self::Selected7(outcome) => &mut outcome.stores,
        }
    }
}

fn terminal_pending(root: &Path, descriptor: &l::S23TerminalRetention) -> Result<()> {
    let dir = root.join("send/native-7");
    for ((name, maximum), expected) in [
        ("statement", w::Capacity::S18LabV1.max_body()),
        ("descriptor", 24576),
        ("archive", 4 * 1024 * 1024),
    ]
    .into_iter()
    .zip(&descriptor.pins[5..])
    {
        l::need(l::s23_terminal_sha256(&l::read(&dir.join(name), maximum)?) == *expected)?;
    }
    l::need(matches!(std::fs::symlink_metadata(dir.join("committed")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound))
}

fn terminal_descriptor(
    r: &mut l::Cursor<'_>,
    root: &Path,
    mut read: impl FnMut(&Path, usize) -> Result<Zeroizing<Vec<u8>>>,
) -> Result<(l::S23TerminalRetention, p::Id)> {
    l::need(root == Path::new(l::PRIVATE_S23).join("rescue-01/p"))?;
    let path = r.path()?;
    let descriptor_sha256 = r.array()?;
    let raw = read(&path, 512)?;
    let descriptor = l::S23TerminalRetention::parse(&raw)?;
    l::need(
        path == root.parent().ok_or(Error::Invalid)?.join(format!(
            "control/storage-recovery-{:04}.terminal-retention.bin",
            descriptor.attempt_index
        )) && descriptor_sha256 == l::s23_terminal_sha256(&raw),
    )?;
    Ok((descriptor, descriptor_sha256))
}

/// Explicit local cache retention only. There is no listener, gateway request,
/// OBSERVE/signing operation, native caller, new publication or financial debit.
fn retain_selected6_terminal(r: &mut l::Cursor<'_>, root: &Path) -> Result<()> {
    eprintln!("S23_TERMINAL_RETENTION disposition=NOT_STARTED stage=0 code=0");
    let (descriptor, descriptor_sha256) = terminal_descriptor(r, root, retained_original_file)?;
    let mut outcome = TerminalRetentionOutcome {
        descriptor,
        descriptor_sha256,
        evidence: None,
        disposition: "NOT_STARTED",
        stage: 0,
        error_class: 0,
        actual_calls: Some(0),
        before_b_records: 0,
        verified: false,
        stores: Vec::new(),
    };
    let result = (|| {
        let (driver, gate) = retained_impl(
            r,
            root,
            true,
            RetainedVersion::RescueGated6,
            Some(RetainedTerminalOutcome::Selected6(&mut outcome)),
            false,
        )?;
        outcome.stage = 2;
        outcome.save()?;
        terminal_pending(root, &outcome.descriptor)?;
        let terminal = l::read(
            &root.join("send/native-6/committed"),
            driver.sender.pair.capacity.max_body(),
        )?;
        let transaction = v::Transaction::parse(&terminal, &driver.sender.pair)?;
        let stores = std::mem::take(&mut outcome.stores);
        l::need(stores.len() == 4)?;
        let before_a = stores[0]
            .publication_current(&driver.sender.services[0].read)?
            .encode()?;
        let before_b = stores[2]
            .publication_current(&driver.sender.services[1].read)?
            .encode()?;
        let already = l::s23_terminal_precheck(
            &driver.sender.pair,
            &outcome.descriptor,
            &terminal,
            &before_a,
            &before_b,
        )?;
        outcome.before_b_records = if already { 5 } else { 4 };
        outcome.stage = 3;
        outcome.save()?;
        let before = [
            l::s23_terminal_state(&stores[0], &driver.sender.services[0].recovery)?,
            l::s23_terminal_state(&stores[2], &driver.sender.services[1].recovery)?,
        ];
        outcome.stage = 4;
        outcome.save()?;
        // Persist uncertainty BEFORE dispatch. A crash can never leave a
        // durable NOT_STARTED receipt after the mutation was entered.
        outcome.dispatch_with(
            |value| value.save(),
            || {
                stores[2]
                    .publication_retain_terminal(&driver.sender.services[1].recovery, &transaction)
            },
        )?;
        for domain in 0..2 {
            l::need(
                l::s23_terminal_state(
                    &stores[domain * 2],
                    &driver.sender.services[domain].recovery,
                )? == before[domain],
            )?;
            l::need(
                stores[domain * 2]
                    .publication_current(&driver.sender.services[domain].read)?
                    .encode()?
                    .as_slice()
                    == terminal.as_slice(),
            )?;
        }
        // Hold the same four Stores from retained startup through the action;
        // normal engine recovery therefore has one lifecycle per Store.
        for store in &stores {
            store.audit()?;
        }
        terminal_pending(root, &outcome.descriptor)?;
        l::need(
            l::read(
                &root.join("send/native-6/committed"),
                driver.sender.pair.capacity.max_body(),
            )?
            .as_slice()
                == terminal.as_slice(),
        )?;
        outcome.verified = true;
        outcome.disposition = if already { "ALREADY_EXACT" } else { "APPLIED" };
        outcome.stage = 7;
        outcome.save()?;
        // Preliminary reopen-ready never certifies terminal retention.
        l::write(
            &outcome
                .evidence
                .as_ref()
                .ok_or(Error::Invalid)?
                .join("terminal-retention-ready"),
            outcome.post_ready_marker()?,
        )?;
        outcome.stage = 8;
        outcome.save()?;
        drop((stores, driver, gate));
        Ok(())
    })();
    if let Err(error) = &result {
        outcome.error_class = *error as u8;
        let _ = outcome.save();
    }
    eprintln!(
        "S23_TERMINAL_RETENTION disposition={} stage={} code={}",
        outcome.disposition, outcome.stage, outcome.error_class
    );
    result
}

const COMPLETED_TAIL_TAG: &[u8] = b"PNDRS23TAIL\x01";
const COMPLETED_TAIL_READY: &[u8] = b"S23_GATED_COMPLETED_NATIVE7_AUDIT_READY\n";

fn completed_tail_binding(r: &mut l::Cursor<'_>, root: &Path) -> Result<[p::Id; 4]> {
    l::need(root == Path::new(l::PRIVATE_S23).join("rescue-01/p"))?;
    r.tag(COMPLETED_TAIL_TAG)?;
    let hashes = [r.array()?, r.array()?, r.array()?, r.array()?];
    l::need(hashes.iter().all(|pin| *pin != [0; 32]))?;
    Ok(hashes)
}

fn audit_completed_tail(r: &mut l::Cursor<'_>, root: &Path) -> Result<()> {
    // Parse the distinct admission before any original Store is opened. The
    // remainder is exactly role26's original selected4 inspection, not GATE6.
    let hashes = completed_tail_binding(r, root)?;
    let (driver, gate) =
        retained_impl(r, root, true, RetainedVersion::RescueSelected4, None, true)?;
    gate.as_ref()
        .and_then(|verified| verified.rescue.as_ref())
        .ok_or(Error::Denied)?
        .check_completed_tail7(root, &hashes)?;
    let evidence = driver.child_receipt_root.clone();
    drop((driver, gate));
    // The selected4 reopen marker is preliminary. This unique marker follows
    // all four normal Store opens/audits, exact terminal checks and clean drops.
    l::write(&evidence.join("completed-tail-ready"), COMPLETED_TAIL_READY)?;
    eprintln!("S23_RETAINED_STARTUP stage=COMPLETED_NATIVE7_AUDIT_ONLY code=0");
    Ok(())
}

/// Copy only A's already authenticated native7 settlement to B. No listener,
/// request loop, wallet/native role, signature or new publication is exposed.
fn retain_completed_terminal(r: &mut l::Cursor<'_>, root: &Path) -> Result<()> {
    eprintln!("S23_COMPLETED_TERMINAL_RETENTION disposition=NOT_STARTED stage=0 code=0");
    let (descriptor, descriptor_sha256) =
        completed_terminal_descriptor(r, root, retained_original_file)?;
    let mut outcome = CompletedTerminalOutcome {
        descriptor,
        descriptor_sha256,
        evidence: None,
        disposition: "NOT_STARTED",
        stage: 0,
        error_class: 0,
        actual_calls: Some(0),
        before_b_records: 0,
        verified: false,
        stores: Vec::new(),
    };
    let result = (|| {
        let (driver, gate) = retained_impl(
            r,
            root,
            true,
            RetainedVersion::RescueSelected4,
            Some(RetainedTerminalOutcome::Selected7(&mut outcome)),
            true,
        )?;
        outcome.stage = 2;
        outcome.save()?;
        let cache = gate
            .as_ref()
            .and_then(|verified| verified.rescue.as_ref())
            .ok_or(Error::Denied)?;
        cache.check_completed_tail7(root, &outcome.descriptor.selected)?;
        let terminal = l::read(
            &root.join("send/native-7/committed"),
            driver.sender.pair.capacity.max_body(),
        )?;
        let transaction = v::Transaction::parse(&terminal, &driver.sender.pair)?;
        let stores = std::mem::take(&mut outcome.stores);
        l::need(stores.len() == 4)?;
        let current_a = stores[0]
            .publication_current(&driver.sender.services[0].read)?
            .encode()?;
        let current_b = stores[2]
            .publication_current(&driver.sender.services[1].read)?
            .encode()?;
        let already = completed_terminal_precheck(
            &driver.sender.pair,
            &outcome.descriptor,
            &terminal,
            &current_a,
            &current_b,
        )?;
        outcome.before_b_records = if already { 5 } else { 4 };
        outcome.stage = 3;
        outcome.save()?;
        let before = [
            l::s23_terminal_state(&stores[0], &driver.sender.services[0].recovery)?,
            l::s23_terminal_state(&stores[2], &driver.sender.services[1].recovery)?,
        ];
        outcome.stage = 4;
        outcome.save()?;
        // Null is deliberate: after this durable write a crash cannot reveal
        // whether the single Store call entered. No automatic retry follows.
        outcome.disposition = "UNKNOWN";
        outcome.actual_calls = None;
        outcome.stage = 5;
        outcome.save()?;
        let applied = stores[2]
            .publication_retain_terminal(&driver.sender.services[1].recovery, &transaction);
        outcome.actual_calls = Some(1);
        applied?;
        outcome.stage = 6;
        outcome.save()?;
        for domain in 0..2 {
            l::need(
                l::s23_terminal_state(
                    &stores[domain * 2],
                    &driver.sender.services[domain].recovery,
                )? == before[domain],
            )?;
            l::need(
                stores[domain * 2]
                    .publication_current(&driver.sender.services[domain].read)?
                    .encode()?
                    .as_slice()
                    == terminal.as_slice(),
            )?;
        }
        for store in &stores {
            store.audit()?;
        }
        cache.check_completed_tail7(root, &outcome.descriptor.selected)?;
        l::need(
            l::read(
                &root.join("send/native-7/committed"),
                driver.sender.pair.capacity.max_body(),
            )?
            .as_slice()
                == terminal.as_slice(),
        )?;
        outcome.verified = true;
        outcome.disposition = if already { "ALREADY_EXACT" } else { "APPLIED" };
        outcome.stage = 7;
        outcome.save()?;
        // Readiness certifies the one retained Store lifecycle has also ended.
        drop((stores, driver, gate));
        l::write(
            &outcome
                .evidence
                .as_ref()
                .ok_or(Error::Invalid)?
                .join("completed-tail-retention-ready"),
            COMPLETED_TERMINAL_READY,
        )?;
        outcome.stage = 8;
        outcome.save()?;
        Ok(())
    })();
    outcome.stores.clear();
    if let Err(error) = &result {
        outcome.error_class = *error as u8;
        let _ = outcome.save();
    }
    eprintln!(
        "S23_COMPLETED_TERMINAL_RETENTION disposition={} stage={} code={}",
        outcome.disposition, outcome.stage, outcome.error_class
    );
    result
}

fn retained(
    r: &mut l::Cursor<'_>,
    root: &Path,
    post_bootstrap: bool,
    version: RetainedVersion,
) -> Result<(Driver, Option<RetainedPostBootstrap>)> {
    retained_impl(r, root, post_bootstrap, version, None, false)
}
fn retained_impl(
    r: &mut l::Cursor<'_>,
    root: &Path,
    post_bootstrap: bool,
    version: RetainedVersion,
    mut terminal_outcome: Option<RetainedTerminalOutcome<'_>>,
    explicit_diagnostics: bool,
) -> Result<(Driver, Option<RetainedPostBootstrap>)> {
    l::need(
        !explicit_diagnostics
            || version == RetainedVersion::RescueSelected4
                && (terminal_outcome.is_none()
                    || matches!(
                        &terminal_outcome,
                        Some(RetainedTerminalOutcome::Selected7(_))
                    )),
    )?;
    let original = r.path()?;
    let backend = r.path()?;
    let clock = r.path()?;
    let worker = executable(r)?;
    let owner_helper = executable(r)?;
    let carrier = r.path()?;
    let recipient_carrier = r.path()?;
    let evidence = r.path()?;
    let rescue_plan = if version == RetainedVersion::RescueGated6 {
        Some(retained_upload::Plan::parse_gated6(r)?)
    } else if version == RetainedVersion::RescueGated5 {
        Some(retained_upload::Plan::parse_gated5(r)?)
    } else if version == RetainedVersion::RescueSelected4 {
        Some(retained_upload::Plan::parse_selected4(r)?)
    } else if version == RetainedVersion::RescueSelected3 {
        Some(retained_upload::Plan::parse_selected3(r)?)
    } else if version == RetainedVersion::RescueSelected2 {
        Some(retained_upload::Plan::parse_selected2(r)?)
    } else if version == RetainedVersion::RescueComplete {
        Some(retained_upload::Plan::parse_complete(r, true)?)
    } else if version == RetainedVersion::RescueUpload {
        Some(retained_upload::Plan::parse(r, true)?)
    } else {
        None
    };
    r.end()?;
    // Missing retained work is loss of original state, never an instruction to
    // initialize replacement directories through an otherwise idempotent helper.
    let layout = retained_bootstrap_layout(root, post_bootstrap, version)?;
    l::need(!evidence.starts_with(root) && !root.starts_with(&evidence))?;
    pndr_mailbox::private_root(&evidence)?;
    l::need(
        std::fs::read_dir(&evidence)
            .map_err(|_| Error::StorageUnavailable)?
            .next()
            .is_none(),
    )?;
    if let Some(outcome) = terminal_outcome.as_mut() {
        outcome.opened(&evidence)?;
    }
    l::need(
        retained_original_file(&carrier, 65709)?.as_slice()
            == l::read(&root.join("original-transport-kit"), 65709)?.as_slice(),
    )?;
    l::need(
        retained_original_file(&recipient_carrier, 65709)?.as_slice()
            == l::read(&root.join("original-recipient-transport-kit"), 65709)?.as_slice(),
    )?;
    let opened = evidence.join("original-opened");
    helper(
        &evidence,
        "retained-open-original",
        &owner_helper,
        2,
        [&original, &backend, &carrier, &opened],
    )?;
    let payload = l::read(&opened, b::MAX_BYTES)?;
    for name in ["original-payload", "original-opened"] {
        l::need(l::read(&root.join(name), b::MAX_BYTES)?.as_slice() == payload.as_slice())?;
    }
    let bootstrap = b::Bootstrap::decode(&payload)?;
    // Restore the common coordinated transport floor before a retained
    // coordinator can expose any operation. This is independent of writer/FENCE.
    if let Some(raw) = pndr_mailbox::authority_store::read_selected(
        &root.join("authority-floor"),
        pndr_mailbox::authority_renewal::MAX_BYTES,
    )
    .map_err(|_| Error::Denied)?
    {
        let update =
            pndr_mailbox::authority_renewal::Bundle::decode(&raw).map_err(|_| Error::Denied)?;
        let first = bootstrap.configs.first().ok_or(Error::Denied)?;
        pndr_mailbox::authority_renewal::check(
            &first.binding,
            &first.manifest,
            &bootstrap.directory,
            None,
            &update,
            time()?,
        )
        .map_err(|_| Error::Denied)?;
    }
    let info = bootstrap.info()?;
    l::need(retained_original_file(&original, 160)?.as_slice() == info.sender.original)?;
    l::need(l::read(&root.join("enrollment"), 8192)?.as_slice() == info.enrollment.as_slice())?;
    shared_service_enrollment(&info.enrollment)?;
    l::need(
        l::read(&root.join("recipient-original"), 4096)?.as_slice()
            == info.recipient_kit.as_slice(),
    )?;
    let recipient_payload = bootstrap.recipient_payload()?;
    for name in ["original-recipient-payload", "original-recipient-opened"] {
        l::need(
            l::read(&root.join(name), b::MAX_BYTES)?.as_slice() == recipient_payload.as_slice(),
        )?;
    }
    l::need(
        l::read(&root.join("service-directory"), d::MAX_ROSTER_BYTES)?.as_slice()
            == bootstrap.directory.as_slice(),
    )?;
    for (slot, config) in bootstrap.configs.iter().enumerate() {
        l::need(
            config.socks_socket == bootstrap.configs[0].socks_socket
                && config.listen_socket == root.join(format!("g{slot}/m.sock"))
                && l::read(&root.join(format!("gateway-{slot}.config")), b::MAX_CONFIG)?.as_slice()
                    == config.encode().map_err(|_| Error::Denied)?.as_slice(),
        )?;
    }
    for (slot, name) in ["sender-contact", "recipient-contact"].iter().enumerate() {
        l::need(
            l::read(&root.join(name).join("independent-root.bin"), 32)?.as_slice()
                == bootstrap.contact_roots[slot],
        )?;
    }
    l::need(
        l::read(&root.join("bootstrap-ready"), 128)?.as_slice()
            == b"S23_ORIGINAL_BOOTSTRAP_AUTHENTICATED\n",
    )?;
    let mut kit = l::Cursor::new(bootstrap.original_kit());
    kit.tag(b"PNDRS19SK\x01")?;
    let sender_pair = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let recipient_pair = checked(w::Pair::parse_for_capacity(
        kit.blob(4096)?,
        w::Capacity::S18LabV1,
    ))?;
    let metrics = Metrics::default();
    let mut services = Vec::new();
    let mut recipients = Vec::new();
    let mut domains = [[0; 32]; 2];
    let context = l::read(&root.join("writer-context"), 40)?;
    for domain in 0..2 {
        domains[domain] = kit.array()?;
        let mut sender = s19::load_sender(&mut kit, &sender_pair, domain, &metrics)?;
        let recipient = s19::load_recipient(&mut kit, &recipient_pair, domain, &metrics)?;
        l::need(
            sender.endpoint == root.join(format!("g{}/m.sock", domain * 2))
                && recipient.endpoint == root.join(format!("g{}/m.sock", domain * 2 + 1)),
        )?;
        let (writer, sender_store) = retained_startup(
            version,
            explicit_diagnostics,
            [
                "SENDER_A_OPEN_AUDIT_AUTHORIZE",
                "SENDER_B_OPEN_AUDIT_AUTHORIZE",
            ][domain],
            if terminal_outcome.is_some() {
                retained_sender_writer_open(
                    &root.join(["sa", "sb"][domain]),
                    &clock,
                    &sender,
                    &context,
                )
                .map(|(writer, store)| (writer, Some(store)))
            } else {
                retained_sender_writer(&root.join(["sa", "sb"][domain]), &clock, &sender, &context)
                    .map(|writer| (writer, None))
            },
        )?;
        sender.writer = Some(writer);
        if let (Some(outcome), Some(store)) = (terminal_outcome.as_mut(), sender_store) {
            outcome.stores().push(store);
        }
        let store = retained_startup(
            version,
            explicit_diagnostics,
            ["RECIPIENT_A_OPEN_AUDIT", "RECIPIENT_B_OPEN_AUDIT"][domain],
            Store::open_with_clock(
                &root.join(["ra", "rb"][domain]),
                Arc::new(Metrics::default()),
                Arc::new(l::LogicalClock(clock.clone())),
            ),
        )?;
        l::need(
            store.enrollment12()?.identity(&metrics) == recipient_pair.domains[domain].enrollment
                && store.pin().public_key() == recipient.catalog.pin().public_key()
                && store.publication_capacity()? == w::Capacity::S18LabV1,
        )?;
        store.authorize(recipient.catalog.read(), 2)?;
        store
            .authorize_catalog_access(recipient.catalog.discover().bytes(), c::Access::Discover)?;
        store.authorize(&recipient.put, 1)?;
        store.authorize10(&recipient.stage)?;
        store.authorize10(&recipient.sponsor)?;
        if let Some(outcome) = terminal_outcome.as_mut() {
            outcome.stores().push(store);
        }
        services.push(sender);
        recipients.push(recipient);
    }
    kit.end()?;
    l::need(domains[0] != domains[1])?;
    let sender = coordinator(
        sender_pair,
        services.try_into().map_err(|_| Error::Invalid)?,
        root.join("send"),
        original,
        clock.clone(),
    );
    pndr_mailbox::private_root(&sender.work)?;
    let recipient = RecipientDelivery::from_recovery(
        recipient_pair,
        recipients.try_into().map_err(|_| Error::Invalid)?,
        root.join("recv"),
        clock.clone(),
        true,
    )?;
    l::need(
        l::read(&root.join("sender-original"), 4096)?.as_slice()
            == retained_read_kit([&sender.services[0], &sender.services[1]])?.as_slice(),
    )?;
    for (group, names) in [["sa", "ra"], ["sb", "rb"]].iter().enumerate() {
        let mut plan = super::TAG.to_vec();
        plan.push(2);
        for path in [root.join(names[0]), root.join(names[1]), clock.clone()] {
            path_blob(&mut plan, &path)?;
        }
        l::need(l::read(&root.join(format!("provider-{group}.plan")), 8192)?.as_slice() == plan)?;
    }
    let owner_worker = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&worker.0)
        .map_err(|_| Error::Denied)?;
    let driver = Driver {
        replacement: None,
        sender,
        recipient,
        own_receive: None,
        routes: Default::default(),
        route_sender_uploads: Default::default(),
        route_sender_key: None,
        aggregate_routes: Default::default(),
        active_route: None,
        delivery_command: None,
        domains,
        children: vec![],
        child_receipt_root: evidence.clone(),
        upload: None,
        draft: None,
        owner_backend: backend,
        owner_worker,
        publication_serial: 0,
        native_upload: std::array::from_fn(|_| Upload {
            members: vec![],
            sets: vec![],
            receipts: vec![],
        }),
        native_copies: vec![],
        startup_pending: None,
        evidence_fault: controls::EvidenceFault::None,
        same_failure_domain: false,
        lose_escape_ack: false,
        omit_reply: false,
        upload_domains: 3,
        skip_upload: None,
    };
    l::need(driver.original_enrollment()? == info.enrollment)?;
    let mut gate = if post_bootstrap {
        Some(retained_bootstrap(
            &driver.sender.pair,
            &driver.sender.work.join("native-1"),
            &context,
        )?)
    } else {
        None
    };
    if let Some(verified) = gate.as_mut() {
        verified.version = version;
        if let Some(plan) = rescue_plan {
            if matches!(
                version,
                RetainedVersion::RescueComplete
                    | RetainedVersion::RescueSelected2
                    | RetainedVersion::RescueSelected3
                    | RetainedVersion::RescueSelected4
                    | RetainedVersion::RescueGated5
                    | RetainedVersion::RescueGated6
            ) {
                retained_upload::complete_evidence_path(&evidence, true)?;
            } else {
                retained_upload::evidence_path(&evidence, true)?;
            }
            let cache = retained_startup(
                version,
                explicit_diagnostics,
                "RETAINED_INSPECT",
                retained_upload::inspect(
                    root,
                    &plan,
                    &driver.sender.pair,
                    &driver.sender.work.join("native-1"),
                    [&driver.sender.services[0], &driver.sender.services[1]],
                    [&driver.recipient.services[0], &driver.recipient.services[1]],
                ),
            )?;
            retained_startup(
                version,
                explicit_diagnostics,
                "CACHE_INVENTORY",
                cache.check_inspection(&plan),
            )?;
            verified.rescue = Some(cache);
        }
        for prior in &layout.discoveries {
            if verified
                .rescue
                .as_ref()
                .is_some_and(|cache| cache.is_validated_selected_discovery(prior))
            {
                // The selected fragment/full discovery was independently
                // checked against the authenticated retained chain above.
                continue;
            }
            retained_startup(
                version,
                explicit_diagnostics,
                "DISCOVERY_VERIFY",
                check_retained_discovery(
                    prior,
                    &driver.sender.work.join("native-1"),
                    &driver.sender.original,
                    &driver.owner_backend,
                    &verified.statement,
                    driver.sender.pair.capacity,
                ),
            )?;
        }
        if layout.postupload {
            check_postupload_statement(&verified.statement, driver.sender.pair.capacity)?;
            verified.postupload = Some(retained_admissions(
                root,
                [&driver.sender.services[0], &driver.sender.services[1]],
                [&driver.recipient.services[0], &driver.recipient.services[1]],
            )?);
        }
    }
    retained_startup(
        version,
        explicit_diagnostics,
        "READY_WRITE",
        l::write(
            &evidence.join("reopen-ready"),
            retained_ready_marker(post_bootstrap, version),
        ),
    )?;
    Ok((driver, gate))
}
fn owner_peer(stream: &UnixStream) -> bool {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        ) == 0
            && len as usize == std::mem::size_of::<libc::ucred>()
            && cred.uid == libc::geteuid()
    }
}
fn local_read(stream: &mut UnixStream, mut bytes: &mut [u8], deadline: Instant) -> Result<()> {
    while !bytes.is_empty() {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(Error::Busy)?;
        stream
            .set_read_timeout(Some(left))
            .map_err(|_| Error::StorageUnavailable)?;
        match stream.read(bytes) {
            Ok(0) => return Err(Error::StorageUnavailable),
            Ok(n) => bytes = &mut bytes[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
            Err(_) => return Err(Error::StorageUnavailable),
        }
    }
    Ok(())
}
fn local_write(stream: &mut UnixStream, mut bytes: &[u8], deadline: Instant) -> Result<()> {
    while !bytes.is_empty() {
        let left = deadline
            .checked_duration_since(Instant::now())
            .filter(|d| !d.is_zero())
            .ok_or(Error::PersistenceUncertain)?;
        stream
            .set_write_timeout(Some(left))
            .map_err(|_| Error::PersistenceUncertain)?;
        match stream.write(bytes) {
            Ok(0) => return Err(Error::PersistenceUncertain),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
            Err(_) => return Err(Error::PersistenceUncertain),
        }
    }
    Ok(())
}
fn local_io_deadline(service_deadline: Instant, phase_started: Instant) -> Instant {
    service_deadline.min(phase_started + Duration::from_secs(120))
}
fn local_request(
    stream: &mut UnixStream,
    driver: &mut Driver,
    cold: bool,
    selected_fresh: bool,
    post_bootstrap: &mut Option<RetainedPostBootstrap>,
    service_deadline: Instant,
    retained_financial: bool,
    retained_cold: bool,
) -> Result<()> {
    l::need(owner_peer(stream))?;
    let started = Instant::now();
    let read_deadline = local_io_deadline(service_deadline, started);
    let mut tag = [0; b"PNDR-NATIVE-COORD-v1\n".len()];
    let mut op = [0];
    let mut len = [0; 8];
    local_read(stream, &mut tag, read_deadline)?;
    local_read(stream, &mut op, read_deadline)?;
    let operation_budget =
        l::s23_selected_coordinator_budget(op[0], retained_financial, retained_cold);
    let request_deadline = service_deadline.min(started + operation_budget);
    // Reserve the existing finite response phase inside the request total.
    // A short remaining service lifetime refuses dispatch rather than extending.
    let response_reserve = Duration::from_secs(if operation_budget > Duration::from_secs(120) {
        120
    } else {
        10
    });
    let handler_deadline = request_deadline
        .checked_sub(response_reserve)
        .ok_or(Error::Busy)?;
    local_read(stream, &mut len, read_deadline)?;
    l::need(tag.as_slice() == b"PNDR-NATIVE-COORD-v1\n")?;
    let len = usize::try_from(u64::from_be_bytes(len)).map_err(|_| Error::Invalid)?;
    l::need(coordinator_request_length_allowed(
        driver.sender.pair.capacity,
        len,
    ))?;
    let mut body = Zeroizing::new(vec![0; len]);
    local_read(stream, &mut body, read_deadline.min(handler_deadline))?;
    let result = if Instant::now() >= handler_deadline {
        Err(Error::PersistenceUncertain)
    } else {
        let _scope = l::s23_request_scope(handler_deadline);
        local_dispatch(driver, cold, selected_fresh, post_bootstrap, op[0], &body)
    };
    // An expired response or handler cannot roll back earlier durable effects.
    // Never replay application bytes or infer nondelivery from this cancellation.
    let response = bounded_native_response(driver.sender.pair.capacity, result);
    let write_deadline = local_io_deadline(request_deadline, Instant::now());
    local_write(stream, &response, write_deadline)
}
fn local_dispatch(
    driver: &mut Driver,
    cold: bool,
    selected_fresh: bool,
    post_bootstrap: &mut Option<RetainedPostBootstrap>,
    op: u8,
    body: &[u8],
) -> Result<Vec<u8>> {
    if post_bootstrap.as_ref().is_some_and(|gate| {
        matches!(
            gate.version,
            RetainedVersion::RescueUpload
                | RetainedVersion::RescueComplete
                | RetainedVersion::RescueSelected2
                | RetainedVersion::RescueSelected3
                | RetainedVersion::RescueSelected4
                | RetainedVersion::RescueGated5
                | RetainedVersion::RescueGated6
        )
    }) {
        return retained_upload::dispatch(
            driver,
            post_bootstrap.as_mut().ok_or(Error::Denied)?,
            op,
            body,
        );
    }
    // Op34 is an explicitly selected fresh/role9/11 upload/admission ACK,
    // never protection evidence. Mandatory challenged op21 stays unchanged.
    // No legacy Driver dispatch or cold/earlier retained role can select it.
    let upload_ack = op == 34 && upload_ack_allowed(cold, selected_fresh, post_bootstrap.as_ref());
    let gated = if op == 34 {
        !upload_ack
    } else {
        post_bootstrap
            .as_ref()
            .is_some_and(|gate| !post_bootstrap_operation_allowed(gate.state, op, body))
    };
    let first_discovery = post_bootstrap
        .as_ref()
        .is_some_and(|gate| gate.state == DiscoveryState::Pending && !gated && op == 32);
    if first_discovery {
        // A failed first discovery cannot expose partially reconstructed fields
        // or silently trigger another application attempt.
        post_bootstrap.as_mut().ok_or(Error::Denied)?.state = DiscoveryState::Failed;
    }
    let mut result = if gated
        || matches!(op, 25..=29)
        || (!cold && op == 33)
        || (cold && !matches!(op, 1 | 2 | 4 | 18 | 21 | 23 | 24 | 32 | 33))
    {
        Err(Error::Denied)
    } else if upload_ack {
        driver.upload_objects(body).map(|()| UPLOAD_ACK.to_vec())
    } else {
        driver.handle(op, body)
    };
    if first_discovery {
        if let Ok(response) = &result {
            let gate = post_bootstrap.as_mut().ok_or(Error::Denied)?;
            match check_bootstrap_discovery(gate, driver, response) {
                Ok(()) => gate.state = DiscoveryState::Ready,
                Err(error) => result = Err(error),
            }
        }
    }
    result
}
pub(super) fn run(raw: &[u8]) -> Result<()> {
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let mut r = l::Cursor::new(raw);
    r.tag(TAG)?;
    let role = r.byte()?;
    if role == 29 {
        return observer_fixture::prepare(&mut r);
    }
    if role == 15 {
        return service_workload::run(&mut r);
    }
    if role == 16 {
        return service_workload::readback(&mut r);
    }
    if role == 19 {
        return retained_upload::probe(&mut r);
    }
    if role == 22 {
        return retained_upload::complete_probe(&mut r);
    }
    if role == 25 {
        return retained_upload::selected4_scope_probe(&mut r);
    }
    let root = r.path()?;
    l::need(l::is_s23_path(&root))?;
    if role == 14 {
        return inspect_operator_authority(&mut r, &root);
    }
    if role == 31 {
        return inspect_transport_authority(&mut r, &root);
    }
    if role == 35 {
        return retain_selected6_terminal(&mut r, &root);
    }
    if role == 36 {
        return audit_completed_tail(&mut r, &root);
    }
    if role == 37 {
        return retain_completed_terminal(&mut r, &root);
    }
    if matches!(role, 32 | 34) {
        // Storage-only qualification shares the actual retained startup path,
        // including normal engine recovery, application audits and readiness.
        // It never waits for backends or constructs a financial listener.
        let version = if role == 34 {
            RetainedVersion::RescueGated6
        } else {
            RetainedVersion::RescueGated5
        };
        let (driver, gate) = retained(&mut r, &root, true, version)?;
        drop((driver, gate));
        eprintln!("S23_RETAINED_STARTUP stage=AUDIT_ONLY_COMPLETE code=0");
        return Ok(());
    }
    if matches!(role, 6 | 8 | 10 | 12 | 17 | 20) {
        return inspect_retained_bootstrap(
            &mut r,
            &root,
            if role == 20 {
                RetainedVersion::RescueComplete
            } else if role == 17 {
                RetainedVersion::RescueUpload
            } else if role == 12 {
                RetainedVersion::DescriptorRetry
            } else if role == 10 {
                RetainedVersion::UploadAck
            } else if role == 8 {
                RetainedVersion::OutageGuarded
            } else {
                RetainedVersion::Original
            },
        );
    }
    l::need(
        l::is_s23_path(&root)
            && matches!(
                role,
                1 | 3 | 4 | 5 | 7 | 9 | 11 | 13 | 18 | 21 | 23 | 24 | 26 | 30 | 33
            ),
    )?;
    pndr_mailbox::private_root(&root)?;
    l::need(matches!(std::fs::symlink_metadata(root.join("c.sock")),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound))?;
    // Original public contact records/factors may already be present. Require
    // exact fresh mutable outputs; never enumerate, delete or reset other inputs.
    if !matches!(role, 4 | 5 | 7 | 9 | 11 | 18 | 21 | 23 | 24 | 26 | 30 | 33)
        && !selected_cold_root(role, &root)
    {
        for name in [
            "sa",
            "ra",
            "sb",
            "rb",
            "sc",
            "sd",
            "send",
            "recv",
            "state",
            "g0",
            "g1",
            "g2",
            "g3",
            "c.sock",
            "bootstrap-ready",
            "enrollment-ready",
            "enrollment",
            "sender-original",
            "recipient-original",
            "original-payload",
            "original-transport-kit",
            "original-opened",
            "original-recipient-payload",
            "original-recipient-transport-kit",
            "original-recipient-opened",
            "writer-context",
            "gateway-0.config",
            "gateway-1.config",
            "gateway-2.config",
            "gateway-3.config",
            "service-directory",
            "provider-0.plan",
            "provider-1.plan",
        ] {
            l::need(
                matches!(std::fs::symlink_metadata(root.join(name)),Err(error) if error.kind()==std::io::ErrorKind::NotFound),
            )?;
        }
    }
    let (mut driver, mut post_bootstrap) = match role {
        1 => (fresh(&mut r, &root, false)?, None),
        13 => (fresh(&mut r, &root, true)?, None),
        3 => (cold(&mut r, &root)?, None),
        4 => retained(&mut r, &root, false, RetainedVersion::Original)?,
        5 => retained(&mut r, &root, true, RetainedVersion::Original)?,
        7 => retained(&mut r, &root, true, RetainedVersion::OutageGuarded)?,
        9 => retained(&mut r, &root, true, RetainedVersion::UploadAck)?,
        11 => retained(&mut r, &root, true, RetainedVersion::DescriptorRetry)?,
        18 => retained(&mut r, &root, true, RetainedVersion::RescueUpload)?,
        21 => retained(&mut r, &root, true, RetainedVersion::RescueComplete)?,
        23 => retained(&mut r, &root, true, RetainedVersion::RescueSelected2)?,
        24 => retained(&mut r, &root, true, RetainedVersion::RescueSelected3)?,
        26 => retained(&mut r, &root, true, RetainedVersion::RescueSelected4)?,
        30 => retained(&mut r, &root, true, RetainedVersion::RescueGated5)?,
        33 => retained(&mut r, &root, true, RetainedVersion::RescueGated6)?,
        _ => return Err(Error::Invalid),
    };
    let deadline = Instant::now() + Duration::from_secs(900);
    while !driver.sender.services.iter().all(|s| s.endpoint.exists())
        || !driver
            .recipient
            .services
            .iter()
            .all(|s| s.endpoint.exists())
    {
        if Instant::now() >= deadline || STOP.load(Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    let socket = root.join("c.sock");
    l::need(socket.as_os_str().len() <= 100 && !socket.exists())?;
    let listener = UnixListener::bind(&socket).map_err(|_| Error::StorageUnavailable)?;
    let owned = std::fs::symlink_metadata(&socket).map_err(|_| Error::StorageUnavailable)?;
    std::fs::set_permissions(&socket, std::fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::StorageUnavailable)?;
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::StorageUnavailable)?;
    unsafe {
        libc::signal(libc::SIGTERM, stop as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, stop as *const () as libc::sighandler_t);
    }
    let deadline = Instant::now() + Duration::from_secs(6 * 3600);
    let retained_financial = selected4_financial_listener(role, &root, driver.sender.pair.capacity);
    let retained_cold = selected_retained_cold_listener(role, &root, driver.sender.pair.capacity);
    let result = (|| {
        while !STOP.load(Ordering::SeqCst) && Instant::now() < deadline {
            match listener.accept() {
                Ok((mut stream, _)) => local_request(
                    &mut stream,
                    &mut driver,
                    role == 3,
                    role == 13,
                    &mut post_bootstrap,
                    deadline,
                    retained_financial,
                    retained_cold,
                )?,
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) =>
                {
                    std::thread::sleep(Duration::from_millis(10))
                }
                Err(_) => return Err(Error::StorageUnavailable),
            }
        }
        Ok(())
    })();
    drop(listener);
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let current = std::fs::symlink_metadata(&socket).map_err(|_| Error::StorageUnavailable)?;
    l::need(
        current.file_type().is_socket()
            && current.dev() == owned.dev()
            && current.ino() == owned.ino(),
    )?;
    std::fs::remove_file(socket).map_err(|_| Error::StorageUnavailable)?;
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn completed_terminal_role37_descriptor_requires_exact_attempt_output_and_target() -> Result<()>
    {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01/p");
        let control = root.parent().ok_or(Error::Invalid)?.join("control");
        let path = control.join("storage-recovery-0012.terminal-retention7.bin");
        let output = control.join("rescue-provider-storage-recovery-0012");
        let make = |attempt: u32, output: &Path, target: [p::Id; 4]| -> Result<Vec<u8>> {
            let mut raw = COMPLETED_TERMINAL_TAG.to_vec();
            raw.extend(attempt.to_be_bytes());
            path_blob(&mut raw, output)?;
            raw.extend([1; 32]);
            for pin in target {
                raw.extend(pin);
            }
            raw.extend([6; 32]);
            raw.push(1);
            Ok(raw)
        };
        let target = [[2; 32], [3; 32], [4; 32], [5; 32]];
        let raw = make(12, &output, target)?;
        let parse = |path: &Path, raw: &[u8], digest: p::Id| {
            let mut plan = Vec::new();
            path_blob(&mut plan, path)?;
            plan.extend(digest);
            plan.push(99);
            let mut reader = l::Cursor::new(&plan);
            let result = completed_terminal_descriptor(&mut reader, &root, |actual, limit| {
                l::need(actual == path && limit == 1024)?;
                Ok(Zeroizing::new(raw.to_vec()))
            })?;
            l::need(reader.byte()? == 99)?;
            reader.end()?;
            Ok::<_, Error>(result)
        };
        let (descriptor, digest) = parse(&path, &raw, l::s23_terminal_sha256(&raw))?;
        assert_eq!(descriptor.attempt_index, 12);
        assert_eq!(descriptor.output, output);
        assert_eq!(descriptor.selected, target);
        assert!(descriptor.allow_already_exact);
        assert_eq!(digest, l::s23_terminal_sha256(&raw));
        assert!(parse(&path, &raw, [0; 32]).is_err());
        assert!(
            parse(
                &control.join("storage-recovery-0013.terminal-retention7.bin"),
                &raw,
                digest
            )
            .is_err()
        );
        let mut missing = target;
        missing[3] = [0; 32];
        for wrong in [
            make(0, &output, target)?,
            make(
                12,
                &control.join("rescue-provider-storage-recovery-0013"),
                target,
            )?,
            make(12, &output, missing)?,
            {
                let mut wrong = raw.clone();
                wrong[0] ^= 1;
                wrong
            },
            {
                let mut wrong = raw.clone();
                wrong.push(0);
                wrong
            },
            raw[..raw.len() - 1].to_vec(),
        ] {
            assert!(parse(&path, &wrong, l::s23_terminal_sha256(&wrong)).is_err());
        }
        assert_ne!(COMPLETED_TERMINAL_READY, COMPLETED_TAIL_READY);
        assert_ne!(COMPLETED_TERMINAL_TAG, l::S23_TERMINAL_RETENTION_TAG);
        Ok(())
    }

    #[test]
    fn completed_tail_role36_diagnostics_follow_actual_results_without_relabeling() -> Result<()> {
        let ok: Result<()> = Ok(());
        let failed: Result<()> = Err(Error::IntegrityFailure);
        for stage in [
            "SENDER_A_OPEN_AUDIT_AUTHORIZE",
            "RECIPIENT_A_OPEN_AUDIT",
            "SENDER_B_OPEN_AUDIT_AUTHORIZE",
            "RECIPIENT_B_OPEN_AUDIT",
            "RETAINED_INSPECT",
            "CACHE_INVENTORY",
            "READY_WRITE",
        ] {
            assert_eq!(
                retained_startup_row(RetainedVersion::RescueSelected4, true, stage, &ok),
                Some(format!("S23_RETAINED_STARTUP stage={stage} code=0"))
            );
            assert_eq!(
                retained_startup_row(RetainedVersion::RescueSelected4, false, stage, &ok),
                None
            );
            assert_eq!(
                retained_startup_row(RetainedVersion::RescueSelected4, true, stage, &failed),
                Some(format!(
                    "S23_RETAINED_STARTUP stage={stage} code={}",
                    Error::IntegrityFailure as u8
                ))
            );
        }
        assert!(
            retained_startup(
                RetainedVersion::RescueSelected4,
                true,
                "RETAINED_INSPECT",
                failed
            )
            .is_err()
        );
        retained_startup(
            RetainedVersion::RescueSelected4,
            true,
            "CACHE_INVENTORY",
            ok,
        )?;
        for version in [RetainedVersion::RescueGated5, RetainedVersion::RescueGated6] {
            assert_eq!(
                retained_startup_row(version, false, "READY_WRITE", &Ok(())),
                Some("S23_RETAINED_STARTUP stage=READY_WRITE code=0".into())
            );
        }
        assert_eq!(
            retained_startup_row(RetainedVersion::Original, false, "READY_WRITE", &Ok(())),
            None
        );
        Ok(())
    }

    #[test]
    fn completed_tail_role36_requires_exact_tag_root_and_four_nonzero_pins() -> Result<()> {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01/p");
        let hashes = [[1; 32], [2; 32], [3; 32], [4; 32]];
        let mut raw = COMPLETED_TAIL_TAG.to_vec();
        for pin in hashes {
            raw.extend(pin);
        }
        let mut cursor = l::Cursor::new(&raw);
        assert_eq!(completed_tail_binding(&mut cursor, &root)?, hashes);
        cursor.end()?;
        assert!(completed_tail_binding(&mut l::Cursor::new(&raw), &root.join("other")).is_err());
        for index in 0..4 {
            let mut wrong = raw.clone();
            wrong[COMPLETED_TAIL_TAG.len() + index * 32
                ..COMPLETED_TAIL_TAG.len() + (index + 1) * 32]
                .fill(0);
            assert!(completed_tail_binding(&mut l::Cursor::new(&wrong), &root).is_err());
        }
        let mut wrong = raw.clone();
        wrong[0] ^= 1;
        assert!(completed_tail_binding(&mut l::Cursor::new(&wrong), &root).is_err());
        for length in [0, COMPLETED_TAIL_TAG.len(), raw.len() - 1] {
            assert!(completed_tail_binding(&mut l::Cursor::new(&raw[..length]), &root).is_err());
        }
        // A valid prefix with no retained remainder still refuses before any
        // original open; it cannot fall back to a listener or role35 action.
        assert!(audit_completed_tail(&mut l::Cursor::new(&raw), &root).is_err());
        assert_ne!(
            COMPLETED_TAIL_READY,
            retained_ready_marker(true, RetainedVersion::RescueSelected4)
        );
        assert_ne!(
            COMPLETED_TAIL_READY,
            retained_ready_marker(true, RetainedVersion::RescueGated6)
        );
        Ok(())
    }

    #[test]
    fn terminal_role35_descriptor_binding_and_unknown_dispatch_are_closed() -> Result<()> {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01/p");
        let mut raw = l::S23_TERMINAL_RETENTION_TAG.to_vec();
        raw.extend(6u32.to_be_bytes());
        for pin in 1..=8u8 {
            raw.extend([pin; 32]);
        }
        raw.push(0);
        let digest = l::s23_terminal_sha256(&raw);
        let path = root
            .parent()
            .ok_or(Error::Invalid)?
            .join("control/storage-recovery-0006.terminal-retention.bin");
        let plan = |path: &Path, digest: p::Id| -> Result<Vec<u8>> {
            let mut result = Vec::new();
            path_blob(&mut result, path)?;
            result.extend(digest);
            result.push(99);
            Ok(result)
        };
        let encoded = plan(&path, digest)?;
        let mut cursor = l::Cursor::new(&encoded);
        let (descriptor, checked) = terminal_descriptor(&mut cursor, &root, |actual, limit| {
            l::need(actual == path && limit == 512)?;
            Ok(Zeroizing::new(raw.clone()))
        })?;
        assert_eq!(checked, digest);
        assert_eq!(cursor.byte()?, 99);
        for (path, hash) in [
            (path.clone(), [0; 32]),
            (
                root.parent()
                    .ok_or(Error::Invalid)?
                    .join("control/storage-recovery-0007.terminal-retention.bin"),
                digest,
            ),
        ] {
            let encoded = plan(&path, hash)?;
            assert!(
                terminal_descriptor(&mut l::Cursor::new(&encoded), &root, |_, _| Ok(
                    Zeroizing::new(raw.clone())
                ))
                .is_err()
            );
        }
        let mut outcome = TerminalRetentionOutcome {
            descriptor,
            descriptor_sha256: digest,
            evidence: Some(PathBuf::from("/public-fixture")),
            disposition: "NOT_STARTED",
            stage: 4,
            error_class: 0,
            actual_calls: Some(0),
            before_b_records: 4,
            verified: false,
            stores: Vec::new(),
        };
        let saved = std::cell::RefCell::new(Vec::new());
        let persist = |value: &TerminalRetentionOutcome| {
            value.save_with(|_, raw| {
                *saved.borrow_mut() = raw.to_vec();
                Ok(())
            })
        };
        assert!(
            outcome
                .dispatch_with(persist, || {
                    let before =
                        String::from_utf8(saved.borrow().clone()).map_err(|_| Error::Invalid)?;
                    assert!(before.contains("\"disposition\":\"UNKNOWN\""));
                    assert!(before.contains("\"actual_calls\":null"));
                    assert!(before.contains("\"logical_cache_write\":null"));
                    Err(Error::PersistenceUncertain)
                })
                .is_err()
        );
        assert_eq!(outcome.actual_calls, Some(1));
        assert_eq!(outcome.disposition, "UNKNOWN");
        assert!(outcome.post_ready_marker().is_err());
        let called = std::cell::Cell::new(false);
        assert!(
            outcome
                .dispatch_with(
                    |_| Err(Error::StorageUnavailable),
                    || {
                        called.set(true);
                        Ok(())
                    }
                )
                .is_err()
        );
        assert!(!called.get());
        assert!(outcome.post_ready_marker().is_err());
        outcome.verified = true;
        outcome.stage = 7;
        outcome.disposition = "APPLIED";
        outcome.actual_calls = Some(1);
        assert_eq!(
            outcome.post_ready_marker()?,
            b"S23_GATED_SELECTED6_TERMINAL_RETAINED\n"
        );
        outcome.error_class = 1;
        assert!(outcome.post_ready_marker().is_err());
        Ok(())
    }

    #[test]
    fn selected_cold_reentry_preserves_original_scope_and_op33_budget() -> Result<()> {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01/s");
        assert!(!cold_existing_mode(&root, false, false)?);
        assert!(!cold_existing_mode(&root, false, true)?);
        assert!(cold_existing_mode(&root, true, true)?);
        assert!(cold_existing_mode(&root, true, false).is_err());
        for other in [
            Path::new(l::PRIVATE_S23).join("rescue-01/p"),
            Path::new(l::PRIVATE_S23).join("rescue-01/s-other"),
            Path::new(l::PRIVATE_S23).join("cold"),
        ] {
            assert!(cold_existing_mode(&other, true, true).is_err());
        }
        for role in [1, 4, 13, 26] {
            assert!(!selected_cold_root(role, &root));
        }
        let selected = selected_retained_cold_listener(3, &root, w::Capacity::S18LabV1);
        assert_eq!(
            l::s23_selected_coordinator_budget(33, false, selected),
            Duration::from_secs(1800)
        );
        assert_eq!(
            l::s23_selected_coordinator_budget(33, false, false),
            Duration::from_secs(600)
        );
        Ok(())
    }

    #[test]
    fn cold_original_reentry_requires_exact_complete_successful_capture() -> Result<()> {
        let paths = [
            Path::new("/original"),
            Path::new("/original-backend"),
            Path::new("/carrier"),
            Path::new("/cold/original-opened"),
        ];
        let plan = helper_plan(2, paths)?;
        let mut exit = b"PNDR-CHILD-EXIT-v1\n".to_vec();
        exit.extend(0i32.to_be_bytes());
        exit.extend(180u64.to_be_bytes());
        exit.push(0);
        checked_original_capture(&plan, &plan, &exit, b"S23_ENROLL PASS\n", b"")?;
        for role in [1, 3] {
            let changed = helper_plan(role, paths)?;
            assert!(
                checked_original_capture(&plan, &changed, &exit, b"S23_ENROLL PASS\n", b"")
                    .is_err()
            );
        }
        for index in 0..paths.len() {
            let mut changed = paths;
            changed[index] = Path::new("/replacement");
            let changed = helper_plan(2, changed)?;
            assert!(
                checked_original_capture(&plan, &changed, &exit, b"S23_ENROLL PASS\n", b"")
                    .is_err()
            );
        }
        for missing in [&b""[..], &exit[..exit.len() - 1]] {
            assert!(
                checked_original_capture(&plan, &plan, missing, b"S23_ENROLL PASS\n", b"").is_err()
            );
        }
        let mut failed = exit.clone();
        let status = b"PNDR-CHILD-EXIT-v1\n".len();
        failed[status..status + 4].copy_from_slice(&1i32.to_be_bytes());
        assert!(
            checked_original_capture(&plan, &plan, &failed, b"S23_ENROLL PASS\n", b"").is_err()
        );
        failed = exit.clone();
        *failed.last_mut().ok_or(Error::Invalid)? = 1;
        assert!(
            checked_original_capture(&plan, &plan, &failed, b"S23_ENROLL PASS\n", b"").is_err()
        );
        assert!(checked_original_capture(&plan, &plan, &exit, b"", b"").is_err());
        assert!(
            checked_original_capture(&plan, &plan, &exit, b"S23_ENROLL PASS\n", b"partial")
                .is_err()
        );
        Ok(())
    }

    #[test]
    fn selected4_live_listener_budget_and_authority_reserve_are_exact() {
        let root = Path::new(l::PRIVATE_S23).join("rescue-01/p");
        let cold = Path::new(l::PRIVATE_S23).join("rescue-01/s");
        assert!(selected4_financial_listener(
            26,
            &root,
            w::Capacity::S18LabV1
        ));
        for role in [30, 33] {
            assert!(selected4_financial_listener(
                role,
                &root,
                w::Capacity::S18LabV1
            ));
            assert!(!selected4_financial_listener(
                role,
                &cold,
                w::Capacity::S18LabV1
            ));
            assert!(!selected4_financial_listener(
                role,
                &root,
                w::Capacity::Legacy
            ));
        }
        assert!(!selected4_financial_listener(
            34,
            &root,
            w::Capacity::S18LabV1
        ));
        assert!(selected_retained_cold_listener(
            3,
            &cold,
            w::Capacity::S18LabV1
        ));
        for role in [3, 21, 23, 24, 25] {
            assert!(!selected4_financial_listener(
                role,
                &root,
                w::Capacity::S18LabV1
            ));
        }
        assert!(!selected4_financial_listener(
            26,
            &root,
            w::Capacity::Legacy
        ));
        assert!(!selected4_financial_listener(
            26,
            &cold,
            w::Capacity::S18LabV1
        ));
        assert!(!selected_retained_cold_listener(
            26,
            &cold,
            w::Capacity::S18LabV1
        ));
        assert!(!selected_retained_cold_listener(
            3,
            &root,
            w::Capacity::S18LabV1
        ));
        assert!(!selected_retained_cold_listener(
            3,
            &cold,
            w::Capacity::Legacy
        ));
        assert!(authority_reserve_allowed(&root, 22_800));
        assert!(!authority_reserve_allowed(&root, 22_801));
        assert!(!authority_reserve_allowed(&root, 0));
        assert!(authority_reserve_allowed(&cold, 3600));
        assert!(!authority_reserve_allowed(&cold, 3601));
        assert_eq!(
            retained_ready_marker(true, RetainedVersion::RescueSelected4),
            b"S23_RESCUE_SELECTED_HISTORY4_COORDINATOR_READY\n"
        );
    }

    #[test]
    fn selected_authority_reserve_requires_current_whole_remaining_window() {
        assert_eq!(remaining_authority(100, 86_500, 200, 3600).unwrap(), 86_300);
        for (now, reserve) in [(99, 1), (86_500, 1), (86_499, 2), (u64::MAX, 1)] {
            assert!(remaining_authority(100, 86_500, now, reserve).is_err());
        }
        assert_eq!(remaining_authority(100, 86_500, 86_499, 1).unwrap(), 1);
    }

    #[test]
    fn selected_fresh_authority_reopens_exact_issuer_and_expires_after_one_day() -> Result<()> {
        let seed = Zeroizing::new([51; 32]);
        let key = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
        let reopened = operator_issuer(seed.as_slice(), key)?;
        assert!(operator_issuer(&[52; 32], key).is_err());
        assert!(operator_issuer(&seed[..31], key).is_err());
        assert!(operator_issuer(&[51; 33], key).is_err());
        let (start, end) = authority_window(100, true)?;
        assert_eq!(end - start, 86400);
        assert_eq!(authority_window(start, false)?.1 - start, 21600);
        assert!(authority_window(u64::MAX - FRESH_AUTHORITY_SECONDS + 1, true).is_err());
        let binding =
            g::routes::Binding::new([1; 32], [2; 32], [3; 32], key).map_err(|_| Error::Invalid)?;
        let route = g::routes::Route::new(
            g::routes::RouteRole::Provider,
            SigningKey::from_bytes(&[52; 32]).verifying_key().to_bytes(),
            "provider-a".to_owned(),
            format!("{}d.onion", "a".repeat(55)),
            81,
            vec![1],
        )
        .map_err(|_| Error::Invalid)?;
        let manifest =
            g::routes::Manifest::new(binding.clone(), 1, [0; 32], start, end, vec![route])
                .map_err(|_| Error::Invalid)?;
        let mut raw = manifest.encode().map_err(|_| Error::Invalid)?;
        raw.extend(
            reopened
                .sign(&g::routes::signature_message(&raw).map_err(|_| Error::Invalid)?)
                .to_bytes(),
        );
        let mut trust = g::routes::Trust::new(binding).map_err(|_| Error::Invalid)?;
        trust.verify(&raw, start).map_err(|_| Error::Denied)?;
        trust.verify(&raw, end - 1).map_err(|_| Error::Denied)?;
        assert!(trust.verify(&raw, end).is_err());
        assert_eq!(seed.as_slice(), &[51; 32]);
        Ok(())
    }

    #[test]
    fn transport_authority_public_inspection_preserves_rooted_signatures_and_scope() -> Result<()> {
        // Deterministic public component keys; no issuer file, Store, wallet,
        // service, retained runtime, or original owner material is opened.
        let signer = SigningKey::from_bytes(&[61; 32]);
        let binding =
            g::routes::Binding::new([1; 32], [2; 32], [3; 32], signer.verifying_key().to_bytes())
                .map_err(|_| Error::Invalid)?;
        let route = g::routes::Route::new(
            g::routes::RouteRole::Provider,
            SigningKey::from_bytes(&[62; 32]).verifying_key().to_bytes(),
            "provider-a".to_owned(),
            format!("{}d.onion", "a".repeat(55)),
            81,
            vec![1],
        )
        .map_err(|_| Error::Invalid)?;
        let manifest = g::routes::Manifest::new(
            binding.clone(),
            1,
            [0; 32],
            100,
            100 + FRESH_AUTHORITY_SECONDS,
            vec![route],
        )
        .map_err(|_| Error::Invalid)?;
        let mut signed_manifest = manifest.encode().map_err(|_| Error::Invalid)?;
        signed_manifest.extend(
            signer
                .sign(&g::routes::signature_message(&signed_manifest).map_err(|_| Error::Invalid)?)
                .to_bytes(),
        );
        let mut configs: Vec<_> = (0..4)
            .map(|slot| g::Config {
                policy: g::routes::Policy::PrivateTorV1,
                binding: binding.clone(),
                expected_manifest_digest: [1; 32],
                manifest: signed_manifest.clone(),
                service_key: [2; 32],
                alias: format!("provider-{slot}"),
                socks_socket: PathBuf::from("/public-component/socks"),
                listen_socket: PathBuf::from(format!("/public-component/g{slot}/m.sock")),
                capacity: w::Capacity::S18LabV1,
                handshake_timeout: Duration::from_secs(90),
                request_timeout: Duration::from_secs(90),
                service_timeout: Duration::from_secs(1800),
                max_connections: 4,
            })
            .collect();
        let mut roster = d::Roster {
            network: binding.network,
            directory_key: binding.directory_key,
            generation: 1,
            not_before: 100,
            expires_at: 100 + FRESH_AUTHORITY_SECONDS,
            services: std::array::from_fn(|slot| {
                let key = SigningKey::from_bytes(&[70 + slot as u8; 32])
                    .verifying_key()
                    .to_bytes();
                d::Descriptor {
                    slot: slot as u8,
                    service: d::service_id(&key),
                    public_key: key,
                    protocol: d::MAILBOX_PROTOCOL,
                    suite: d::ED25519_SHA256_SUITE,
                    operator: format!("operator-{slot}"),
                    failure_domain: format!("domain-{slot}"),
                    endpoint: format!("provider-{slot}"),
                    limits: d::Limits {
                        objects: 32,
                        bytes: 65536,
                        object_bytes: 4096,
                        catalog_records: 64,
                        control_records: 32,
                        migration_records: 16,
                        completion_objects: 8,
                        completion_bytes: 32768,
                        retention_seconds: 1800,
                    },
                }
            }),
        };
        let sign_directory = |roster: &d::Roster| -> Result<Vec<u8>> {
            let mut raw = roster.encode().map_err(|_| Error::Invalid)?;
            raw.extend(
                signer
                    .sign(&d::signature_message(&raw).map_err(|_| Error::Invalid)?)
                    .to_bytes(),
            );
            Ok(raw)
        };
        let signed_directory = sign_directory(&roster)?;
        checked_original_signed_authority(&configs, &signed_directory)?;
        assert!(checked_original_signed_authority(&[], &signed_directory).is_err());
        let mut damaged = signed_directory.clone();
        *damaged.last_mut().ok_or(Error::Invalid)? ^= 1;
        assert!(checked_original_signed_authority(&configs, &damaged).is_err());
        *configs[3].manifest.last_mut().ok_or(Error::Invalid)? ^= 1;
        assert!(checked_original_signed_authority(&configs, &signed_directory).is_err());
        configs[3].manifest = signed_manifest;
        roster.expires_at -= 1;
        assert!(checked_original_signed_authority(&configs, &sign_directory(&roster)?).is_err());
        roster.expires_at += 1;
        configs[3].binding.directory_key =
            SigningKey::from_bytes(&[63; 32]).verifying_key().to_bytes();
        assert!(checked_original_signed_authority(&configs, &sign_directory(&roster)?).is_err());
        let selected = Path::new(l::PRIVATE_S23).join("rescue-01/p");
        for reserve in [0u64, 22_801] {
            assert!(
                inspect_transport_authority(&mut l::Cursor::new(&reserve.to_be_bytes()), &selected)
                    .is_err()
            );
        }
        assert!(
            inspect_transport_authority(
                &mut l::Cursor::new(&3600u64.to_be_bytes()),
                &Path::new(l::PRIVATE_S23).join("rescue-01/s"),
            )
            .is_err()
        );
        let mut unexpected_operator = Vec::new();
        path_blob(&mut unexpected_operator, Path::new("/unreachable-issuer"))?;
        unexpected_operator.extend(3600u64.to_be_bytes());
        assert!(
            inspect_transport_authority(&mut l::Cursor::new(&unexpected_operator), &selected)
                .is_err()
        );
        Ok(())
    }

    // Deterministic public component keys only. No Store, retained private
    // runtime, network, original owner factor, or signing experiment is used.
    fn fixture_sign(key: &SigningKey, domain: &[u8], kind: u8, body: &mut Vec<u8>) {
        let mut message = domain.to_vec();
        message.push(kind);
        message.extend((body.len() as u32).to_be_bytes());
        message.extend_from_slice(body);
        body.extend(key.sign(&message).to_bytes());
    }

    fn fixture_catalog(key: &SigningKey, namespace: p::Id) -> Result<c::Enrollment> {
        let m = Metrics::default();
        let pin = p::Pin::new([1; 32], key.verifying_key().to_bytes(), &m)?;
        let mut discover = b"PNDRS11C\x01".to_vec();
        for id in [pin.network(), pin.service(), &namespace, &[2; 32], &[3; 32]] {
            discover.extend(id);
        }
        discover.extend(1u64.to_be_bytes());
        discover.extend([1, 8]);
        fixture_sign(key, b"CEC-PNDR-S11-AUTH\x01", 1, &mut discover);
        let discover = c::Discover::parse(&discover, &pin, &m)?;
        let mut read = b"PNDRS09C\x01".to_vec();
        for id in [pin.network(), pin.service(), &namespace, &[4; 32]] {
            read.extend(id);
        }
        read.push(2);
        read.extend(65536u32.to_be_bytes());
        read.extend(1048576u64.to_be_bytes());
        read.extend(64u32.to_be_bytes());
        read.extend(1u64.to_be_bytes());
        fixture_sign(key, b"CEC-PNDR-S09-AUTH\x01", 1, &mut read);
        let read = p::Capability::parse(&read, &pin, &m)?;
        c::Enrollment::new(
            pin, namespace, [2; 32], [5; 32], 256, [6; 32], [7; 32], 1, discover, read, &m,
        )
    }

    struct AdmissionFixture {
        root: PathBuf,
        dirs: [PathBuf; 2],
        catalogs: [[c::Enrollment; 2]; 2],
        puts: [[p::Id; 2]; 2],
        sponsors: [[p::Id; 2]; 2],
    }
    impl AdmissionFixture {
        fn new() -> Result<Self> {
            use std::os::unix::fs::DirBuilderExt;
            let root = std::env::temp_dir().join(format!(
                "cec-s23-admission-component-{}-{}",
                std::process::id(),
                hex_id(&l::random()?)
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .map_err(|_| Error::StorageUnavailable)?;
            let dirs = [root.join("sender"), root.join("recipient")];
            let keys = [
                SigningKey::from_bytes(&[51; 32]),
                SigningKey::from_bytes(&[52; 32]),
            ];
            let catalogs = [
                [
                    fixture_catalog(&keys[0], [11; 32])?,
                    fixture_catalog(&keys[1], [12; 32])?,
                ],
                [
                    fixture_catalog(&keys[0], [13; 32])?,
                    fixture_catalog(&keys[1], [14; 32])?,
                ],
            ];
            let puts = [[[21; 32], [22; 32]], [[23; 32], [24; 32]]];
            let sponsors = [[[31; 32], [32; 32]], [[33; 32], [34; 32]]];
            let fixture = Self {
                root,
                dirs,
                catalogs,
                puts,
                sponsors,
            };
            for scope in 0..2 {
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&fixture.dirs[scope])
                    .map_err(|_| Error::StorageUnavailable)?;
                let batch = [3, 0][scope];
                for domain in 0..2 {
                    let e = &fixture.catalogs[scope][domain];
                    let mut members = Vec::new();
                    for slot in 0..3 {
                        let request = [70 + (scope * 6 + domain * 3 + slot) as u8; 32];
                        let association = a::Association {
                            object: request,
                            length: (slot + 1) as u32,
                            digest: [90 + slot as u8; 32],
                            grant: fixture.puts[scope][domain],
                            generation: 1,
                            request,
                        };
                        let mut receipt = b"PNDRS09A\x01\x01".to_vec();
                        for id in [
                            e.pin().network(),
                            e.pin().service(),
                            e.namespace(),
                            &association.grant,
                            &request,
                            &request,
                        ] {
                            receipt.extend(id);
                        }
                        receipt.extend(association.length.to_be_bytes());
                        receipt.extend(association.digest);
                        receipt.extend((slot as u64 + 1).to_be_bytes());
                        receipt.extend(1u64.to_be_bytes());
                        fixture_sign(&keys[domain], b"CEC-PNDR-S09-AUTH\x01", 2, &mut receipt);
                        for (prefix, raw) in [
                            ("request", request.to_vec()),
                            ("admission", 100u64.to_be_bytes().to_vec()),
                            ("receipt", receipt),
                        ] {
                            fixture.write(scope, &format!("{prefix}-{domain}-{slot:02}"), &raw)?;
                        }
                        members.push(association);
                    }
                    let set = [110 + (scope * 2 + domain) as u8; 32];
                    let units = a::set_units(&members)?;
                    let fields = a::ProtectedFields {
                        namespace: *e.namespace(),
                        account: *e.account(),
                        policy: *e.policy(),
                        original_grant: fixture.sponsors[scope][domain],
                        original_request: set,
                        operation_grant: fixture.sponsors[scope][domain],
                        operation_request: set,
                        previous: [0; 32],
                        generation: 1,
                        admitted_at: 100,
                        recorded_at: 100,
                        until: 180,
                        charge: a::cost(units, 100, 180)?,
                        units,
                        step: 0,
                        members,
                    };
                    let expected = fields.expected_body(e.pin())?;
                    let mut protected = expected.clone();
                    fixture_sign(&keys[domain], b"CEC-PNDR-S10-AUTH\x01", 3, &mut protected);
                    for (prefix, raw) in [
                        ("set", set.to_vec()),
                        ("set-time", 100u64.to_be_bytes().to_vec()),
                        ("expected", expected),
                        ("protected", protected),
                    ] {
                        fixture.write(scope, &format!("{prefix}-{domain}-{batch}"), &raw)?;
                    }
                }
            }
            Ok(fixture)
        }
        fn write(&self, scope: usize, name: &str, raw: &[u8]) -> Result<()> {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(self.dirs[scope].join(name))
                .and_then(|mut file| file.write_all(raw))
                .map_err(|_| Error::StorageUnavailable)
        }
        fn scope(
            &self,
            scope: usize,
            aliases: &mut std::collections::BTreeSet<(u64, u64)>,
        ) -> Result<[Upload; 2]> {
            retained_admission_scope(
                &self.dirs[scope],
                [3, 0][scope],
                [&self.catalogs[scope][0], &self.catalogs[scope][1]],
                self.puts[scope],
                self.sponsors[scope],
                aliases,
            )
        }
        fn check(&self) -> Result<[Upload; 4]> {
            let mut aliases = std::collections::BTreeSet::new();
            let [sa, sb] = self.scope(0, &mut aliases)?;
            let [ra, rb] = self.scope(1, &mut aliases)?;
            l::need(aliases.len() == 52)?;
            Ok([ra, sa, rb, sb])
        }
    }
    impl Drop for AdmissionFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn retained_postupload_authenticates_all_52_files_and_original_scope_pins() -> Result<()> {
        let fixture = AdmissionFixture::new()?;
        let uploads = fixture.check()?;
        assert!(uploads.iter().all(|upload| upload.members.len() == 3
            && upload.sets.len() == 1
            && upload.receipts.len() == 1));
        let mut aliases = std::collections::BTreeSet::new();
        assert!(
            retained_admission_scope(
                &fixture.dirs[0],
                3,
                [&fixture.catalogs[1][0], &fixture.catalogs[0][1]],
                fixture.puts[0],
                fixture.sponsors[0],
                &mut aliases
            )
            .is_err()
        );
        Ok(())
    }

    #[test]
    fn retained_postupload_rejects_missing_extra_and_wrong_length_files() -> Result<()> {
        let fixture = AdmissionFixture::new()?;
        let path = fixture.dirs[0].join("request-0-00");
        let saved = std::fs::read(&path).unwrap();
        std::fs::remove_file(&path).unwrap();
        assert!(fixture.check().is_err());
        fixture.write(0, "request-0-00", &saved)?;
        fixture.write(0, "unknown", &[])?;
        assert!(fixture.check().is_err());
        std::fs::remove_file(fixture.dirs[0].join("unknown")).unwrap();
        std::fs::write(path, &saved[..31]).unwrap();
        assert!(fixture.check().is_err());
        Ok(())
    }

    #[test]
    fn retained_postupload_rejects_signatures_associations_and_saved_times() -> Result<()> {
        let fixture = AdmissionFixture::new()?;
        for name in [
            "receipt-0-00",
            "protected-0-3",
            "expected-0-3",
            "request-0-00",
            "set-0-3",
            "set-time-0-3",
            "admission-0-00",
        ] {
            let path = fixture.dirs[0].join(name);
            let saved = std::fs::read(&path).unwrap();
            let mut wrong = saved.clone();
            *wrong.last_mut().unwrap() ^= 1;
            std::fs::write(&path, wrong).unwrap();
            assert!(fixture.check().is_err(), "{name}");
            std::fs::write(path, saved).unwrap();
        }
        fixture.check()?;
        Ok(())
    }

    #[test]
    fn retained_postupload_rejects_aliases_modes_and_reused_file_identity() -> Result<()> {
        use std::os::unix::fs::symlink;
        let fixture = AdmissionFixture::new()?;
        let path = fixture.dirs[0].join("request-0-00");
        let alias = fixture.dirs[1].join("request-0-00");
        let saved = std::fs::read(&alias).unwrap();
        std::fs::remove_file(&alias).unwrap();
        std::fs::hard_link(&path, &alias).unwrap();
        assert!(fixture.check().is_err());
        std::fs::remove_file(&alias).unwrap();
        symlink(&path, &alias).unwrap();
        assert!(fixture.check().is_err());
        std::fs::remove_file(alias).unwrap();
        fixture.write(1, "request-0-00", &saved)?;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o400)).unwrap();
        assert!(fixture.check().is_err());
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let mut aliases = std::collections::BTreeSet::new();
        fixture.scope(0, &mut aliases)?;
        assert!(fixture.scope(0, &mut aliases).is_err());
        Ok(())
    }

    #[test]
    fn retained_postupload_fresh_discovery_requires_exact_original_and_delivery_uploads()
    -> Result<()> {
        let fixture = AdmissionFixture::new()?;
        let admissions = fixture.check()?;
        let original = DiscoveryFixture::new()?;
        let capacity = w::Capacity::S18LabV1;
        let mut statement = checked(w::Statement::parse_for_capacity(
            &original.statement,
            capacity,
        ))?;
        for domain in 0..2 {
            let closure = &mut statement.closure[domain];
            let members = (0..17)
                .map(|slot| {
                    encode_association(&a::Association {
                        object: [130 + slot as u8; 32],
                        length: 1,
                        digest: [150 + slot as u8; 32],
                        grant: [170 + domain as u8; 32],
                        generation: 1,
                        request: [130 + slot as u8; 32],
                    })
                })
                .collect::<Vec<_>>();
            closure.root = members[0];
            statement.intents[domain] = members[16];
            closure.members = members;
            closure.sets = (0..3)
                .map(|slot| [180 + (domain * 3 + slot) as u8; 64])
                .collect();
        }
        let gate = RetainedPostBootstrap {
            version: RetainedVersion::Original,
            statement: checked(statement.encode())?,
            copies: vec![],
            state: DiscoveryState::Pending,
            postupload: Some(admissions.clone()),
            rescue: None,
        };
        let mut current = admissions.clone();
        for domain in 0..2 {
            let sender = &mut current[domain * 2 + 1];
            for member in &statement.closure[domain].members {
                sender.members.push(decode_association(member)?);
            }
            sender.sets.extend(&statement.closure[domain].sets);
            sender.receipts.extend((0..3).map(|_| (vec![], vec![])));
            sender.members.reverse();
            sender.sets.reverse();
        }
        check_postupload_discovery(&gate, &current, &admissions, capacity)?;
        for mutation in 0..7 {
            let mut wrong = current.clone();
            match mutation {
                0 => {
                    wrong[0].members.pop();
                }
                1 => {
                    let extra = wrong[1].members[0].clone();
                    wrong[1].members.push(extra);
                }
                2 => wrong[1].members[0].digest[0] ^= 1,
                3 => wrong[2].sets[0][0] ^= 1,
                4 => {
                    wrong[3].sets.pop();
                }
                5 => wrong[0].receipts[0].1[0] ^= 1,
                _ => {
                    wrong[1].receipts.pop();
                }
            }
            assert!(
                check_postupload_discovery(&gate, &wrong, &admissions, capacity).is_err(),
                "mutation {mutation}"
            );
        }
        Ok(())
    }

    #[test]
    fn retained_postupload_layout_requires_both_scopes_and_exactly_two_discoveries() -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let fixture = DiscoveryFixture::new()?;
        assert!(
            !retained_bootstrap_layout(&fixture.root, true, RetainedVersion::Original)?.postupload
        );
        assert!(
            retained_bootstrap_layout(&fixture.root, false, RetainedVersion::Original).is_err()
        );
        let send = fixture.root.join("send/admitted-delivery");
        let recv = fixture.root.join("recv/admitted-delivery");
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&send)
            .unwrap();
        assert!(retained_bootstrap_layout(&fixture.root, true, RetainedVersion::Original).is_err());
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&recv)
            .unwrap();
        assert!(retained_bootstrap_layout(&fixture.root, true, RetainedVersion::Original).is_err());
        let second = fixture
            .root
            .join("send")
            .join(format!("discovery-{}", "b".repeat(64)));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&second)
            .unwrap();
        let layout = retained_bootstrap_layout(&fixture.root, true, RetainedVersion::Original)?;
        assert!(layout.postupload && layout.discoveries.len() == 2);
        // Each named discovery must independently pass the existing exact
        // original-intent check; an empty second directory cannot be trusted.
        assert!(
            check_retained_discovery(
                &second,
                &fixture.native,
                &fixture.original,
                &fixture.backend,
                &fixture.statement,
                w::Capacity::S18LabV1
            )
            .is_err()
        );
        std::fs::remove_dir(recv).unwrap();
        assert!(retained_bootstrap_layout(&fixture.root, true, RetainedVersion::Original).is_err());
        Ok(())
    }

    #[test]
    fn retained_outage_guarded_layout_requires_exactly_three_authenticated_discoveries()
    -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let fixture = DiscoveryFixture::new()?;
        let check = |version| retained_bootstrap_layout(&fixture.root, true, version);
        // The new admission cannot use the original preupload fallback.
        assert!(check(RetainedVersion::OutageGuarded).is_err());
        assert!(
            retained_bootstrap_layout(&fixture.root, false, RetainedVersion::OutageGuarded)
                .is_err()
        );
        for path in ["send/admitted-delivery", "recv/admitted-delivery"] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(fixture.root.join(path))
                .unwrap();
        }
        assert!(check(RetainedVersion::OutageGuarded).is_err());
        fixture.add_discovery('b')?;
        assert!(check(RetainedVersion::Original)?.postupload);
        assert!(check(RetainedVersion::OutageGuarded).is_err());
        let third = fixture.add_discovery('c')?;
        let layout = check(RetainedVersion::OutageGuarded)?;
        assert!(layout.postupload && layout.discoveries.len() == 3);
        // In particular, the older serving and inspection admission cannot
        // silently accept this newer state.
        assert!(check(RetainedVersion::Original).is_err());
        let authenticate = || -> Result<()> {
            for prior in &layout.discoveries {
                check_retained_discovery(
                    prior,
                    &fixture.native,
                    &fixture.original,
                    &fixture.backend,
                    &fixture.statement,
                    w::Capacity::S18LabV1,
                )?;
            }
            Ok(())
        };
        authenticate()?;
        let intent = third.join("intent-0");
        let original = std::fs::read(&intent).unwrap();
        let mut changed = original.clone();
        changed[0] ^= 1;
        std::fs::write(&intent, changed).unwrap();
        assert!(authenticate().is_err());
        std::fs::write(&intent, &original).unwrap();
        authenticate()?;
        // Exact bounds also reject a new currentness directory at admission;
        // only the subsequent live op32 may create that fourth directory.
        fixture.add_discovery('d')?;
        assert!(check(RetainedVersion::OutageGuarded).is_err());
        Ok(())
    }

    #[test]
    fn retained_upload_ack_layout_requires_exactly_four_discoveries() -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let fixture = DiscoveryFixture::new()?;
        let check = |version| retained_bootstrap_layout(&fixture.root, true, version);
        assert!(check(RetainedVersion::UploadAck).is_err());
        for path in ["send/admitted-delivery", "recv/admitted-delivery"] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(fixture.root.join(path))
                .unwrap();
        }
        for suffix in ['b', 'c'] {
            fixture.add_discovery(suffix)?;
        }
        assert!(check(RetainedVersion::OutageGuarded)?.postupload);
        assert!(check(RetainedVersion::UploadAck).is_err());
        fixture.add_discovery('d')?;
        let layout = check(RetainedVersion::UploadAck)?;
        assert!(layout.postupload && layout.discoveries.len() == 4);
        assert!(check(RetainedVersion::Original).is_err());
        assert!(check(RetainedVersion::OutageGuarded).is_err());
        for dir in &layout.discoveries {
            check_retained_discovery(
                dir,
                &fixture.native,
                &fixture.original,
                &fixture.backend,
                &fixture.statement,
                w::Capacity::S18LabV1,
            )?;
        }
        fixture.add_discovery('e')?;
        assert!(check(RetainedVersion::UploadAck).is_err());
        Ok(())
    }

    #[test]
    fn retained_descriptor_retry_requires_exactly_five_authenticated_discoveries() -> Result<()> {
        use std::os::unix::fs::DirBuilderExt;
        let fixture = DiscoveryFixture::new()?;
        let check = |version| retained_bootstrap_layout(&fixture.root, true, version);
        assert!(check(RetainedVersion::DescriptorRetry).is_err());
        assert!(
            retained_bootstrap_layout(&fixture.root, false, RetainedVersion::DescriptorRetry)
                .is_err()
        );
        for path in ["send/admitted-delivery", "recv/admitted-delivery"] {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(fixture.root.join(path))
                .unwrap();
        }
        for suffix in ['b', 'c', 'd'] {
            fixture.add_discovery(suffix)?;
        }
        assert!(check(RetainedVersion::UploadAck)?.postupload);
        assert!(check(RetainedVersion::DescriptorRetry).is_err());
        let fifth = fixture.add_discovery('e')?;
        let layout = check(RetainedVersion::DescriptorRetry)?;
        assert!(layout.postupload && layout.discoveries.len() == 5);
        for version in [
            RetainedVersion::Original,
            RetainedVersion::OutageGuarded,
            RetainedVersion::UploadAck,
        ] {
            assert!(check(version).is_err());
            assert_ne!(
                retained_ready_marker(true, version),
                retained_ready_marker(true, RetainedVersion::DescriptorRetry)
            );
        }
        assert_eq!(
            retained_ready_marker(true, RetainedVersion::DescriptorRetry),
            b"S23_RETAINED_DESCRIPTOR_RETRY_COORDINATOR_AUTHENTICATED\n"
        );
        let authenticate = || -> Result<()> {
            for prior in &layout.discoveries {
                check_retained_discovery(
                    prior,
                    &fixture.native,
                    &fixture.original,
                    &fixture.backend,
                    &fixture.statement,
                    w::Capacity::S18LabV1,
                )?;
            }
            Ok(())
        };
        authenticate()?;
        let intent = fifth.join("intent-0");
        let original = std::fs::read(&intent).unwrap();
        let mut changed = original.clone();
        changed[0] ^= 1;
        std::fs::write(&intent, changed).unwrap();
        assert!(authenticate().is_err());
        std::fs::write(&intent, original).unwrap();
        authenticate()?;
        fixture.add_discovery('f')?;
        assert!(check(RetainedVersion::DescriptorRetry).is_err());
        Ok(())
    }

    #[test]
    fn retained_upload_ack_requires_new_version_ready_postupload_and_non_cold() {
        let mut gate = RetainedPostBootstrap {
            version: RetainedVersion::UploadAck,
            statement: vec![],
            copies: vec![],
            state: DiscoveryState::Ready,
            postupload: Some(std::array::from_fn(|_| Upload {
                members: vec![],
                sets: vec![],
                receipts: vec![],
            })),
            rescue: None,
        };
        assert!(!upload_ack_allowed(false, false, None));
        assert!(upload_ack_allowed(false, true, None));
        assert!(!upload_ack_allowed(true, true, None));
        for version in [RetainedVersion::UploadAck, RetainedVersion::DescriptorRetry] {
            gate.version = version;
            gate.state = DiscoveryState::Ready;
            assert!(upload_ack_allowed(false, false, Some(&gate)));
            assert!(!upload_ack_allowed(true, false, Some(&gate)));
            for state in [DiscoveryState::Pending, DiscoveryState::Failed] {
                gate.state = state;
                assert!(!upload_ack_allowed(false, false, Some(&gate)));
            }
        }
        gate.state = DiscoveryState::Ready;
        for version in [RetainedVersion::Original, RetainedVersion::OutageGuarded] {
            gate.version = version;
            assert!(!upload_ack_allowed(false, false, Some(&gate)));
        }
        gate.version = RetainedVersion::UploadAck;
        gate.postupload = None;
        assert!(!upload_ack_allowed(false, false, Some(&gate)));
        gate.version = RetainedVersion::DescriptorRetry;
        assert!(!upload_ack_allowed(false, false, Some(&gate)));
        // The established operation allowlist never makes op34 global, even
        // after discovery. It is selected only by the explicit version above.
        assert!(!post_bootstrap_operation_allowed(
            DiscoveryState::Ready,
            34,
            &[]
        ));
    }

    #[test]
    #[ignore = "explicit isolated nonfinancial component-upload-ack-01 provisioning; no listeners"]
    fn retained_upload_ack_replays_real_signed_receipts_without_provider() -> Result<()> {
        use std::os::unix::fs::MetadataExt;
        // Exact separately authorized disposable fixture. Refuse an existing
        // run; retain its state on either success or failure. No wallet, owner
        // factor, native publication, carrier or financial network is involved.
        let root = Path::new(l::PRIVATE_S23).join("component-upload-ack-01");
        l::need(!root.exists())?;
        private_dir(&root)?;
        let clock = root.join("clock");
        l::write(&clock, &100u64.to_be_bytes())?;
        for path in [
            "send",
            "recv",
            "send/admitted-delivery",
            "recv/admitted-delivery",
        ] {
            private_dir(&root.join(path))?;
        }
        let capacity = w::Capacity::S18LabV1;
        let network = l::random()?;
        let session = l::random()?;
        let seeds = [l::random()?, l::random()?];
        let mut originals = Vec::new();
        for (slot, name) in ["sa", "ra", "sb", "rb"].iter().enumerate() {
            originals.push(l::provision_s18_capacity_domain(
                &root.join(name),
                network,
                session,
                &clock,
                &seeds[slot / 2],
                slot % 2 == 1,
                capacity,
            )?);
        }
        let objects: [[Vec<u8>; 3]; 2] = std::array::from_fn(|scope| {
            std::array::from_fn(|slot| vec![10 + scope as u8, 20 + slot as u8, 30])
        });
        let metrics = Arc::new(Metrics::default());
        for domain in 0..2 {
            for scope in 0..2 {
                let original = &originals[domain * 2 + usize::from(scope == 0)];
                let dir = root.join(if scope == 0 {
                    "recv/admitted-delivery"
                } else {
                    "send/admitted-delivery"
                });
                let put = &original.puts[0];
                let stage = original
                    .permissions
                    .iter()
                    .find(|permission| {
                        permission.fields().right == 1
                            && permission.fields().grant == put.grant().id
                    })
                    .ok_or(Error::Invalid)?;
                let sponsor = original
                    .permissions
                    .iter()
                    .find(|permission| {
                        permission.fields().right == 2
                            && permission.fields().stage == put.grant().id
                    })
                    .ok_or(Error::Invalid)?;
                let store = Store::open_with_clock(
                    &original.root,
                    metrics.clone(),
                    Arc::new(l::LogicalClock(clock.clone())),
                )?;
                // Production admission entrypoint, with its normal signed
                // capabilities, ledger, ticket and receipt checks; no sockets.
                let call =
                    |op, permission: &a::Permission, query, body: &[u8]| -> Result<Vec<u8>> {
                        let raw = a::request(op, permission, query, body)?;
                        let header = a::Header10::parse(
                            raw.len() - 4,
                            &raw[4..4 + a::HEADER],
                            &store.pin(),
                            &metrics,
                        )?;
                        store.handle10(&header, &raw[4 + a::HEADER..])
                    };
                let mut members = Vec::new();
                for slot in 0..3 {
                    let bytes = &objects[scope][slot];
                    let request = l::random()?;
                    let ticket = call(
                        1,
                        stage,
                        request,
                        &a::reserve_body(
                            request,
                            bytes.len() as u32,
                            p::hash(bytes, &metrics),
                            140,
                        ),
                    )?;
                    let mut materialize = ticket;
                    materialize.extend(bytes);
                    let receipt = call(2, stage, request, &materialize)?;
                    let verified = p::Receipt::verify(
                        &receipt,
                        original.catalog.pin(),
                        original.catalog.namespace(),
                        &request,
                        &metrics,
                    )?;
                    verified.verify_bytes(bytes, &metrics)?;
                    members.push(a::Association::from_receipt(&verified));
                    for (prefix, raw) in [
                        ("request", request.to_vec()),
                        ("admission", 100u64.to_be_bytes().to_vec()),
                        ("receipt", receipt),
                    ] {
                        l::write(&dir.join(format!("{prefix}-{domain}-{slot:02}")), &raw)?;
                    }
                }
                members.sort_by_key(|member| member.object);
                let set = l::random()?;
                let units = a::set_units(&members)?;
                let fields = a::ProtectedFields {
                    namespace: *original.catalog.namespace(),
                    account: *original.catalog.account(),
                    policy: *original.catalog.policy(),
                    original_grant: sponsor.fields().grant,
                    original_request: set,
                    operation_grant: sponsor.fields().grant,
                    operation_request: set,
                    previous: [0; 32],
                    generation: 1,
                    admitted_at: 100,
                    recorded_at: 100,
                    until: 180,
                    charge: a::cost(units, 100, 180)?,
                    units,
                    step: 0,
                    members,
                };
                let expected = fields.expected_body(original.catalog.pin())?;
                let protected = call(3, sponsor, set, &a::protect_body(180, &fields.members)?)?;
                a::Protected::verify(&protected, original.catalog.pin(), &fields, &metrics)?;
                let batch = if scope == 0 { 0 } else { 3 };
                for (prefix, raw) in [
                    ("set", set.to_vec()),
                    ("set-time", 100u64.to_be_bytes().to_vec()),
                    ("expected", expected),
                    ("protected", protected),
                ] {
                    l::write(&dir.join(format!("{prefix}-{domain}-{batch}")), &raw)?;
                }
            }
        }
        let [sa, ra, sb, rb]: [l::Original; 4] =
            originals.try_into().map_err(|_| Error::Invalid)?;
        let sender_pair = pair([11; 160], &sa, &sb, &metrics);
        let recipient_pair = pair([12; 160], &ra, &rb, &metrics);
        let sender = coordinator(
            sender_pair,
            [service(sa), service(sb)],
            root.join("send"),
            root.join("unused-original"),
            clock.clone(),
        );
        let recipient = RecipientDelivery::from_recovery(
            recipient_pair,
            [
                delivery::DeliveryService::from_original(ra)?,
                delivery::DeliveryService::from_original(rb)?,
            ],
            root.join("recv"),
            clock.clone(),
            true,
        )?;
        // This retained file handle is structurally required by Driver but
        // never executed or read by the upload/evidence paths under test.
        let mut driver = Driver {
            replacement: None,
            sender,
            recipient,
            own_receive: None,
            routes: Default::default(),
            route_sender_uploads: Default::default(),
            route_sender_key: None,
            aggregate_routes: Default::default(),
            active_route: None,
            delivery_command: None,
            domains: [l::random()?, l::random()?],
            children: vec![],
            child_receipt_root: root.clone(),
            upload: None,
            draft: None,
            owner_backend: root.join("unused-backend"),
            owner_worker: File::open(&clock).map_err(|_| Error::StorageUnavailable)?,
            publication_serial: 0,
            native_upload: std::array::from_fn(|_| Upload {
                members: vec![],
                sets: vec![],
                receipts: vec![],
            }),
            native_copies: vec![],
            startup_pending: None,
            evidence_fault: controls::EvidenceFault::None,
            same_failure_domain: false,
            lose_escape_ack: false,
            omit_reply: false,
            upload_domains: 3,
            skip_upload: None,
        };
        let admissions = retained_admissions(
            &root,
            [&driver.sender.services[0], &driver.sender.services[1]],
            [&driver.recipient.services[0], &driver.recipient.services[1]],
        )?;
        driver.upload = Some(admissions.clone());
        // This component starts after the separately tested current-authority
        // gate. It cannot claim that a synthetic empty statement is authority.
        let mut gate = Some(RetainedPostBootstrap {
            version: RetainedVersion::UploadAck,
            statement: vec![],
            copies: vec![],
            state: DiscoveryState::Ready,
            postupload: Some(admissions),
            rescue: None,
        });
        let mut body = vec![6];
        for scope in 0..2 {
            for slot in 0..3 {
                body.extend([scope as u8, slot as u8]);
                l::blob(&mut body, &objects[scope][slot])?;
            }
        }
        let snapshot = || -> Result<Vec<(PathBuf, Vec<u8>, u64, i64, i64)>> {
            let mut files = Vec::new();
            for (scope, batch) in [("send", 3), ("recv", 0)] {
                let dir = root.join(scope).join("admitted-delivery");
                l::need(retained_directory_entries(&dir, 26)? == retained_admission_names(batch))?;
                for name in retained_admission_names(batch) {
                    let path = dir.join(name);
                    let meta =
                        std::fs::symlink_metadata(&path).map_err(|_| Error::StorageUnavailable)?;
                    let raw = std::fs::read(&path).map_err(|_| Error::StorageUnavailable)?;
                    files.push((path, raw, meta.ino(), meta.mtime(), meta.mtime_nsec()));
                }
            }
            Ok(files)
        };
        let before = snapshot()?;
        for service in driver
            .sender
            .services
            .iter()
            .map(|service| &service.endpoint)
            .chain(
                driver
                    .recipient
                    .services
                    .iter()
                    .map(|service| &service.endpoint),
            )
        {
            l::need(matches!(std::fs::symlink_metadata(service), Err(error)
                if error.kind() == std::io::ErrorKind::NotFound))?;
        }
        assert!(matches!(driver.handle(34, &body), Err(Error::Denied)));
        assert_eq!(
            local_dispatch(&mut driver, false, false, &mut gate, 34, &body)?,
            UPLOAD_ACK
        );
        for (offset, byte) in [(7, 255), (1, 1), (2, 1)] {
            let mut altered = body.clone();
            altered[offset] = byte;
            assert!(local_dispatch(&mut driver, false, false, &mut gate, 34, &altered).is_err());
        }
        // ACK is not challenged evidence. Both the historical op18 and the
        // mandatory next op21 still fail with real unavailable endpoints.
        assert!(matches!(
            driver.handle(18, &body),
            Err(Error::StorageUnavailable)
        ));
        assert!(matches!(
            local_dispatch(&mut driver, false, false, &mut gate, 21, &[0; 128]),
            Err(Error::StorageUnavailable)
        ));
        assert_eq!(snapshot()?, before);
        Ok(())
    }

    struct DiscoveryFixture {
        root: PathBuf,
        dir: PathBuf,
        native: PathBuf,
        original: PathBuf,
        backend: PathBuf,
        statement: Vec<u8>,
    }
    impl DiscoveryFixture {
        fn new() -> Result<Self> {
            use std::os::unix::fs::DirBuilderExt;
            let root = std::env::temp_dir().join(format!(
                "cec-s23-discovery-component-{}-{}",
                std::process::id(),
                hex_id(&l::random()?),
            ));
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&root)
                .map_err(|_| Error::StorageUnavailable)?;
            let native = root.join("send/native-1");
            let dir = root
                .join("send")
                .join(format!("discovery-{}", "a".repeat(64)));
            let original = root.join("independent-original");
            let backend = root.join("independent-backend");
            for path in [
                root.join("send"),
                root.join("recv"),
                native.clone(),
                dir.clone(),
                dir.join("owner-0"),
            ] {
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(path)
                    .map_err(|_| Error::StorageUnavailable)?;
            }
            let capsule = b"public-component-capsule";
            let control = b"public-component-control";
            let association = |domain: u8, ordinal: u8, bytes: &[u8]| {
                encode_association(&a::Association {
                    object: [ordinal; 32],
                    length: bytes.len() as u32,
                    digest: p::hash(bytes, &Metrics::default()),
                    grant: [domain + 1; 32],
                    generation: 1,
                    request: [ordinal; 32],
                })
            };
            let template = w::Statement {
                capacity: w::Capacity::S18LabV1,
                pair: [1; 32],
                request: [2; 32],
                kind: w::PUBLISH,
                generation: 1,
                session: [3; 32],
                native: w::NativeBinding {
                    parent: [0; 32],
                    head: [4; 32],
                    private_manifest: [5; 32],
                    public_record: [6; 32],
                    command: [7; 32],
                    command_kind: 3,
                    archive_digest: [8; 32],
                    archive_length: 1,
                },
                intents: [[0; 140]; 2],
                closure: std::array::from_fn(|domain| {
                    let root = association(domain as u8, 1, capsule);
                    w::Closure {
                        root,
                        members: vec![root],
                        sets: vec![[domain as u8 + 1; 64]],
                    }
                }),
                expected: [[0; 112]; 2],
                next_session: [0; 32],
                next_grants: [[0; 32]; 2],
            };
            let intent = checked(w::Intent::new(template))?;
            let plain = checked(intent.encode())?;
            let statement = checked(intent.finish(std::array::from_fn(|domain| {
                association(domain as u8, 2, control)
            })))?;
            let statement = checked(statement.encode())?;
            let mut request = b"PNDRS17A\x02".to_vec();
            request.push(5);
            for path in [
                &original,
                &backend,
                &dir.join("control-0"),
                &dir.join("intent-0"),
            ] {
                path_blob(&mut request, path)?;
            }
            let mut exit = b"PNDR-CHILD-EXIT-v1\n".to_vec();
            exit.extend(0i32.to_be_bytes());
            exit.extend(u64::MAX.to_be_bytes()); // non-authorizing elapsed DATA
            exit.push(0);
            for (path, raw) in [
                (native.join("control"), control.as_slice()),
                (native.join("intent"), plain.as_slice()),
                (dir.join("control-0"), control.as_slice()),
                (dir.join("intent-0"), plain.as_slice()),
                (dir.join("owner-0/owner-5.request"), request.as_slice()),
                (
                    dir.join("owner-0/owner-5.stdout"),
                    b"S17_ARCHIVE_OWNER_COMPLETE=5\n".as_slice(),
                ),
                (dir.join("owner-0/owner-5.stderr"), b"".as_slice()),
                (dir.join("owner-0/owner-5.exit"), exit.as_slice()),
            ] {
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(path)
                    .and_then(|mut file| file.write_all(raw))
                    .map_err(|_| Error::StorageUnavailable)?;
            }
            Ok(Self {
                root,
                dir,
                native,
                original,
                backend,
                statement,
            })
        }
        fn check(&self) -> Result<()> {
            check_retained_discovery(
                &self.dir,
                &self.native,
                &self.original,
                &self.backend,
                &self.statement,
                w::Capacity::S18LabV1,
            )
        }
        fn add_discovery(&self, suffix: char) -> Result<PathBuf> {
            use std::os::unix::fs::DirBuilderExt;
            let dir = self
                .root
                .join("send")
                .join(format!("discovery-{}", suffix.to_string().repeat(64)));
            for path in [dir.clone(), dir.join("owner-0")] {
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(path)
                    .map_err(|_| Error::StorageUnavailable)?;
            }
            let write = |path: &Path, bytes: &[u8]| -> Result<()> {
                OpenOptions::new()
                    .create_new(true)
                    .write(true)
                    .mode(0o600)
                    .open(path)
                    .and_then(|mut file| file.write_all(bytes))
                    .map_err(|_| Error::StorageUnavailable)
            };
            for name in [
                "control-0",
                "intent-0",
                "owner-0/owner-5.stdout",
                "owner-0/owner-5.stderr",
                "owner-0/owner-5.exit",
            ] {
                let bytes =
                    std::fs::read(self.dir.join(name)).map_err(|_| Error::StorageUnavailable)?;
                write(&dir.join(name), &bytes)?;
            }
            let mut request = b"PNDRS17A\x02".to_vec();
            request.push(5);
            for path in [
                &self.original,
                &self.backend,
                &dir.join("control-0"),
                &dir.join("intent-0"),
            ] {
                path_blob(&mut request, path)?;
            }
            write(&dir.join("owner-0/owner-5.request"), &request)?;
            Ok(dir)
        }
    }
    impl Drop for DiscoveryFixture {
        fn drop(&mut self) {
            // Only this test's fresh random owner-private temporary fixture.
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    #[test]
    fn retained_discovery_accepts_read_only_original_evidence_and_binds_full_intent() -> Result<()>
    {
        let fixture = DiscoveryFixture::new()?;
        let files = [
            "control-0",
            "intent-0",
            "owner-0/owner-5.request",
            "owner-0/owner-5.stdout",
            "owner-0/owner-5.stderr",
            "owner-0/owner-5.exit",
        ];
        let before = files
            .iter()
            .map(|name| std::fs::read(fixture.dir.join(name)).unwrap())
            .collect::<Vec<_>>();
        assert!(retained_work_layout(&fixture.root, false).is_err());
        assert!(retained_work_layout(&fixture.root, true)? == Some(fixture.dir.clone()));
        fixture.check()?;
        for (name, expected) in files.iter().zip(before) {
            assert_eq!(std::fs::read(fixture.dir.join(name)).unwrap(), expected);
        }
        let old = std::fs::read(fixture.native.join("intent")).unwrap();
        let mut template = checked(w::Intent::parse_for_capacity(&old, w::Capacity::S18LabV1))?
            .template()
            .clone();
        template.request[0] ^= 1;
        let changed = checked(checked(w::Intent::new(template))?.encode())?;
        // Equal plaintext copies alone are insufficient: the full intent must
        // still finish to the exact previously authenticated statement.
        std::fs::write(fixture.native.join("intent"), &changed).unwrap();
        std::fs::write(fixture.dir.join("intent-0"), &changed).unwrap();
        assert!(fixture.check().is_err());
        Ok(())
    }

    #[test]
    fn retained_discovery_rejects_unknown_entries_metadata_and_foreign_plan() -> Result<()> {
        use std::os::unix::fs::{PermissionsExt, symlink};
        let fixture = DiscoveryFixture::new()?;
        fixture.check()?;
        let extra = fixture.dir.join("owner-0/unknown");
        std::fs::write(&extra, b"x").unwrap();
        assert!(fixture.check().is_err());
        std::fs::remove_file(extra).unwrap();
        assert!(
            check_retained_discovery(
                &fixture.dir,
                &fixture.native,
                &fixture.root.join("foreign-original"),
                &fixture.backend,
                &fixture.statement,
                w::Capacity::S18LabV1
            )
            .is_err()
        );
        let control = fixture.dir.join("control-0");
        std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(fixture.check().is_err());
        std::fs::set_permissions(&control, std::fs::Permissions::from_mode(0o600)).unwrap();
        let alias = fixture.root.join("control-alias");
        std::fs::hard_link(&control, &alias).unwrap();
        assert!(fixture.check().is_err());
        std::fs::remove_file(alias).unwrap();
        let saved = fixture.root.join("saved-control");
        std::fs::rename(&control, &saved).unwrap();
        symlink(&saved, &control).unwrap();
        assert!(fixture.check().is_err());
        std::fs::remove_file(&control).unwrap();
        std::fs::rename(&saved, &control).unwrap();
        let original = std::fs::read(&control).unwrap();
        std::fs::write(&control, vec![1; 65537]).unwrap();
        assert!(fixture.check().is_err());
        std::fs::write(&control, original).unwrap();
        fixture.check()?;
        let exit = fixture.dir.join("owner-0/owner-5.exit");
        let original = std::fs::read(&exit).unwrap();
        let mut failed = original.clone();
        failed[b"PNDR-CHILD-EXIT-v1\n".len() + 3] = 1;
        std::fs::write(&exit, failed).unwrap();
        assert!(fixture.check().is_err());
        std::fs::write(&exit, original).unwrap();
        let stderr = fixture.dir.join("owner-0/owner-5.stderr");
        std::fs::write(&stderr, b"unexpected").unwrap();
        assert!(fixture.check().is_err());
        std::fs::write(&stderr, b"").unwrap();
        fixture.check()?;
        std::fs::create_dir(fixture.root.join("send/unknown")).unwrap();
        // The third sibling cannot be hidden by a two-entry enumeration cap.
        assert!(retained_work_layout(&fixture.root, true).is_err());
        Ok(())
    }

    #[test]
    fn retained_bootstrap_content_uses_production_plain_sha256_and_chunk_order() -> Result<()> {
        // Public fixture DATA only. This is the exact content-check helper used
        // by live role5 and offline role6, after their full certificate checks.
        let archive = b"abc";
        let archive_hash = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        let metrics = Metrics::default();
        assert_eq!(p::hash(archive, &metrics), archive_hash);
        assert_ne!(w::digest(archive), archive_hash);
        let capsule = vec![0x31; 3062];
        let stream = vec![0x51; 933765];
        let control = vec![0x71; 7071];
        // Match native_publish: capsule, 15 stream chunks, then control. The
        // public repeating chunks also exercise discovery's hash deduplication.
        let mut blobs = vec![(0, capsule.as_slice())];
        blobs.extend(stream.chunks(65536).map(|bytes| (1, bytes)));
        blobs.push((2, control.as_slice()));
        assert_eq!(blobs.len(), 17);
        let closure = |domain: u8| {
            let members = blobs
                .iter()
                .enumerate()
                .map(|(ordinal, (_, bytes))| {
                    encode_association(&a::Association {
                        object: [ordinal as u8 + 1; 32],
                        length: bytes.len() as u32,
                        digest: p::hash(bytes, &metrics),
                        grant: [domain + 1; 32],
                        generation: 1,
                        request: [ordinal as u8 + 1; 32],
                    })
                })
                .collect::<Vec<_>>();
            w::Closure {
                root: members[0],
                members,
                sets: vec![[domain + 1; 64]],
            }
        };
        let statement = w::Statement {
            capacity: w::Capacity::S18LabV1,
            pair: [1; 32],
            request: [2; 32],
            kind: w::PUBLISH,
            generation: 1,
            session: [3; 32],
            native: w::NativeBinding {
                parent: [0; 32],
                head: [4; 32],
                private_manifest: [5; 32],
                public_record: [6; 32],
                command: [7; 32],
                command_kind: 3,
                archive_digest: archive_hash,
                archive_length: archive.len() as u64,
            },
            intents: [[8; 140]; 2],
            closure: [closure(0), closure(1)],
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        let copies = check_bootstrap_content(&statement, archive, &blobs)?;
        assert_eq!(copies.len(), 4);
        assert!(copies.contains(&(0, p::hash(&capsule, &metrics), capsule.len())));
        assert!(copies.contains(&(2, p::hash(&control, &metrics), control.len())));
        let mut wrong = statement.clone();
        wrong.native.archive_digest = w::digest(archive);
        assert!(check_bootstrap_content(&wrong, archive, &blobs).is_err());
        assert!(check_bootstrap_content(&statement, b"abd", &blobs).is_err());
        let mut wrong = statement.clone();
        let mut association = decode_association(&wrong.closure[0].members[0])?;
        association.digest = w::digest(&capsule);
        wrong.closure[0].members[0] = encode_association(&association);
        wrong.closure[0].root = wrong.closure[0].members[0];
        assert!(check_bootstrap_content(&wrong, archive, &blobs).is_err());
        let mut reordered = blobs.clone();
        reordered.swap(0, 16);
        assert!(check_bootstrap_content(&statement, archive, &reordered).is_err());
        assert!(check_bootstrap_content(&statement, archive, &blobs[..16]).is_err());
        Ok(())
    }

    #[test]
    fn retained_postbootstrap_work_layout_is_exact_and_preserves_role4() {
        let original = vec![std::ffi::OsString::from("native-1")];
        assert!(retained_work_names_allowed(false, &[], &[]));
        assert!(!retained_work_names_allowed(true, &[], &[]));
        assert!(retained_work_names_allowed(true, &original, &[]));
        assert!(!retained_work_names_allowed(false, &original, &[]));
        assert!(!retained_work_names_allowed(true, &original, &original));
        let prior = std::ffi::OsString::from(format!("discovery-{}", "a0".repeat(32)));
        assert!(retained_work_names_allowed(
            true,
            &[prior.clone(), original[0].clone()],
            &[]
        ));
        assert!(!retained_work_names_allowed(false, &[prior], &[]));
        for suffix in ["A0".repeat(32), "a".repeat(63), "a".repeat(65)] {
            assert!(!discovery_name(std::ffi::OsStr::new(&format!(
                "discovery-{suffix}"
            ))));
        }
        for names in [
            vec![std::ffi::OsString::from("native-2")],
            vec![
                std::ffi::OsString::from("native-1"),
                std::ffi::OsString::from("discovery-old"),
            ],
            vec![
                std::ffi::OsString::from("native-1"),
                std::ffi::OsString::from("native-2"),
            ],
        ] {
            assert!(!retained_work_names_allowed(true, &names, &[]));
        }
    }

    #[test]
    fn retained_postbootstrap_gate_requires_discovery_and_forbids_fence_or_rebootstrap() {
        for op in 0..=u8::MAX {
            assert_eq!(
                post_bootstrap_operation_allowed(DiscoveryState::Pending, op, &[]),
                op == 32,
            );
            assert!(!post_bootstrap_operation_allowed(
                DiscoveryState::Failed,
                op,
                &[]
            ));
        }
        assert!(!post_bootstrap_operation_allowed(
            DiscoveryState::Pending,
            32,
            &[1],
        ));
        for op in [1, 2, 4, 17, 18, 19, 20, 21, 23, 24, 32] {
            assert!(post_bootstrap_operation_allowed(
                DiscoveryState::Ready,
                op,
                &[]
            ));
        }
        for op in [0, 5, 22, 25, 26, 27, 28, 29, 33, 255] {
            assert!(!post_bootstrap_operation_allowed(
                DiscoveryState::Ready,
                op,
                &[]
            ));
        }
        let mut binding = w::NativeBinding {
            parent: [1; 32],
            head: [2; 32],
            private_manifest: [3; 32],
            public_record: [4; 32],
            command: [5; 32],
            command_kind: 1,
            archive_digest: [6; 32],
            archive_length: 1,
        };
        assert!(post_bootstrap_operation_allowed(
            DiscoveryState::Ready,
            3,
            &binding.encode()
        ));
        binding.parent = [0; 32];
        assert!(!post_bootstrap_operation_allowed(
            DiscoveryState::Ready,
            3,
            &binding.encode()
        ));
        binding.parent = [1; 32];
        binding.command_kind = 3;
        assert!(!post_bootstrap_operation_allowed(
            DiscoveryState::Ready,
            3,
            &binding.encode()
        ));
        assert!(!post_bootstrap_operation_allowed(
            DiscoveryState::Ready,
            3,
            &[0; 200]
        ));
    }

    #[test]
    fn retained_bootstrap_statement_keeps_original_pair_and_generation() -> Result<()> {
        // Public statement metadata only. Runtime admission additionally
        // requires the existing five original-key-signed certificate records.
        let raw = enrollment_fixture(PROVIDER_SEED_DOMAIN)?;
        let mut r = l::Cursor::new(&raw);
        r.tag(b"PNDRS17EN\x01")?;
        let pair = checked(w::Pair::parse_for_capacity(
            r.blob(4096)?,
            w::Capacity::S18LabV1,
        ))?;
        let mut context = 1u64.to_be_bytes().to_vec();
        context.extend([7; 32]);
        let statement = w::Statement {
            capacity: pair.capacity,
            pair: checked(pair.identity())?,
            request: [1; 32],
            kind: w::PUBLISH,
            generation: 1,
            session: [7; 32],
            native: w::NativeBinding {
                parent: [0; 32],
                head: [2; 32],
                private_manifest: [3; 32],
                public_record: [4; 32],
                command: [5; 32],
                command_kind: 3,
                archive_digest: [6; 32],
                archive_length: 1,
            },
            intents: [[1; 140]; 2],
            closure: std::array::from_fn(|_| w::Closure {
                root: [1; 140],
                members: vec![[1; 140]],
                sets: vec![[1; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        };
        check_bootstrap_statement(&pair, &statement, &context)?;
        for changed in 0..7 {
            let mut wrong = statement.clone();
            match changed {
                0 => wrong.kind = w::FENCE,
                1 => wrong.generation = 2,
                2 => wrong.session[0] ^= 1,
                3 => wrong.native.parent[0] = 1,
                4 => wrong.native.command_kind = 1,
                5 => wrong.pair[0] ^= 1,
                _ => wrong.capacity = w::Capacity::Legacy,
            }
            assert!(check_bootstrap_statement(&pair, &wrong, &context).is_err());
        }
        assert!(check_bootstrap_statement(&pair, &statement, &context[..39]).is_err());
        context[7] = 2;
        assert!(check_bootstrap_statement(&pair, &statement, &context).is_err());
        Ok(())
    }

    #[test]
    fn completed_handler_can_reply_after_request_read_deadline() -> Result<()> {
        // Simulate the observed 187-second publication handler without waiting
        // or making any provider/native call. The old shared deadline rejects
        // even the first response byte; the completed phase gets its own bound.
        let completed = Instant::now();
        let service_deadline = completed + Duration::from_secs(600);
        let read_deadline =
            local_io_deadline(service_deadline, completed - Duration::from_secs(187));
        assert!(read_deadline < completed);
        let response = bounded_native_response(w::Capacity::S18LabV1, Ok(vec![23, 6]));
        let (mut writer, mut reader) = UnixStream::pair().map_err(|_| Error::StorageUnavailable)?;
        assert!(matches!(
            local_write(&mut writer, &response, read_deadline),
            Err(Error::PersistenceUncertain)
        ));
        reader
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        assert!(matches!(reader.read(&mut [0]), Err(error)
            if error.kind() == std::io::ErrorKind::WouldBlock));
        reader
            .set_nonblocking(false)
            .and_then(|()| reader.set_read_timeout(Some(Duration::from_secs(1))))
            .map_err(|_| Error::StorageUnavailable)?;
        let write_deadline = local_io_deadline(service_deadline, completed);
        assert_eq!(write_deadline, completed + Duration::from_secs(120));
        local_write(&mut writer, &response, write_deadline)?;
        let mut actual = vec![0; response.len()];
        reader
            .read_exact(&mut actual)
            .map_err(|_| Error::StorageUnavailable)?;
        assert_eq!(actual, response);
        Ok(())
    }

    #[test]
    fn fresh_response_budget_cannot_extend_absolute_service_deadline() -> Result<()> {
        let completed = Instant::now();
        let service_deadline = completed + Duration::from_secs(1);
        assert_eq!(
            local_io_deadline(service_deadline, completed),
            service_deadline,
        );
        let expired = completed - Duration::from_nanos(1);
        let (mut writer, _reader) = UnixStream::pair().map_err(|_| Error::StorageUnavailable)?;
        assert!(matches!(
            local_write(
                &mut writer,
                b"response",
                local_io_deadline(expired, completed),
            ),
            Err(Error::PersistenceUncertain)
        ));
        Ok(())
    }

    #[test]
    fn retained_writer_context_rejects_changed_original_tuple() -> Result<()> {
        // Public metadata component only. Actual retained-open additionally
        // verifies the signed capability and current Store registry membership.
        let pin = p::Pin::new(
            [1; 32],
            SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes(),
            &Metrics::default(),
        )?;
        let enrollment = j::Enrollment {
            pin,
            namespace: [3; 32],
            account: [4; 32],
            policy: [5; 32],
            lane: j::LaneFields {
                lane: [6; 32],
                config: [7; 32],
                writer_generation: 8,
                writer_session: [9; 32],
                writer_grant: [10; 32],
                read_grant: [11; 32],
                recovery_grant: [12; 32],
            },
            base_digest: [13; 32],
        };
        let fields = j::CapabilityFields {
            namespace: enrollment.namespace,
            account: enrollment.account,
            policy: enrollment.policy,
            lane: enrollment.lane.lane,
            config: enrollment.lane.config,
            grant: enrollment.lane.writer_grant,
            session: enrollment.lane.writer_session,
            generation: enrollment.lane.writer_generation,
            right: j::WRITER,
        };
        let mut context = fields.generation.to_be_bytes().to_vec();
        context.extend(fields.session);
        check_retained_writer_context(&enrollment, &fields, &context)?;
        let mut wrong = context.clone();
        wrong[8] ^= 1;
        assert!(check_retained_writer_context(&enrollment, &fields, &wrong).is_err());
        assert!(check_retained_writer_context(&enrollment, &fields, &context[..39]).is_err());
        for changed in 0..5 {
            let mut wrong = fields.clone();
            match changed {
                0 => wrong.namespace[0] ^= 1,
                1 => wrong.grant[0] ^= 1,
                2 => wrong.session[0] ^= 1,
                3 => wrong.generation += 1,
                _ => wrong.right = j::RECOVERY,
            }
            assert!(check_retained_writer_context(&enrollment, &wrong, &context).is_err());
        }
        Ok(())
    }

    fn enrollment_fixture(seed_domains: [usize; 4]) -> Result<Vec<u8>> {
        let metrics = Metrics::default();
        let network = [1; 32];
        let keys = [11, 12, 13, 14].map(|seed| {
            SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes()
        });
        let mut services = Vec::new();
        for (slot, domain) in seed_domains.into_iter().enumerate() {
            let pin = p::Pin::new(network, keys[domain], &metrics)?;
            services.push(w::Domain {
                service: *pin.service(),
                key: *pin.public_key(),
                enrollment: [slot as u8 + 21; 32],
            });
        }
        let pair = |slots: [usize; 2], owner: u8| {
            let mut original = [owner; 160];
            original[..32].copy_from_slice(&network);
            w::Pair {
                capacity: w::Capacity::S18LabV1,
                original,
                domains: slots.map(|slot| services[slot].clone()),
            }
        };
        let sender = pair([0, 2], 7);
        let recipient = pair([1, 3], 8);
        let mut out = b"PNDRS17EN\x01".to_vec();
        l::blob(&mut out, &checked(sender.encode())?)?;
        l::blob(&mut out, &checked(recipient.encode())?)?;
        // Same recipient/sender row ordering as assemble_driver_with_endpoints.
        for slot in [1, 0, 3, 2] {
            let service = &services[slot];
            for id in [
                network,
                service.service,
                service.key,
                [40 + (slot / 2) as u8; 32],
                [50 + slot as u8; 32],
                [60 + slot as u8; 32],
                [70 + slot as u8; 32],
                [80 + slot as u8; 32],
                [90 + slot as u8; 32],
            ] {
                out.extend(id);
            }
            out.extend(256u64.to_be_bytes());
        }
        Ok(out)
    }

    #[test]
    fn assembled_enrollment_shares_service_within_each_independent_domain() -> Result<()> {
        // Public deterministic codec fixture only: no Store, filesystem,
        // original owner factor, gateway, native node or network execution.
        shared_service_enrollment(&enrollment_fixture(PROVIDER_SEED_DOMAIN)?)?;
        // The exact former four-independent-keys arrangement must fail; merely
        // keeping two valid Pair encodings does not meet the scope contract.
        assert!(shared_service_enrollment(&enrollment_fixture([0, 1, 2, 3])?).is_err());
        // Pair's existing codec must still reject one service reused across
        // domains; this repair does not collapse the independent domains.
        assert!(enrollment_fixture([0, 0, 0, 0]).is_err());
        Ok(())
    }
}
