//! Owner-local issuance and installation. Paths name private files; no seed,
//! signed private association or raw metadata is emitted to stdout/stderr.
//! Usage: issue ORIGINAL ISSUER FLOOR STAGE now LIFETIME_SECONDS
//!        install ORIGINAL FLOOR STAGE
//! ORIGINAL is the unchanged original-payload. Issue is create-once/resumable;
//! install selects exact staged bytes under the retained floor lock. Restart
//! public backend and gateways after all target floors have been installed.
use ed25519_dalek::SigningKey;
use pndr_mailbox::{authority_renewal as a, authority_store as s, s23_bootstrap::Bootstrap};
use std::{
    io,
    path::Path,
    time::{SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;
fn bad() -> io::Error {
    io::Error::other("AUTHORITY_RENEWAL_REFUSED")
}
fn read(path: &Path, max: usize) -> io::Result<Vec<u8>> {
    s::read(path, max)?.ok_or_else(bad)
}
fn timestamp() -> io::Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|n| n.as_secs())
        .map_err(|_| bad())
}
fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().collect();
    let issue = args.get(1).is_some_and(|v| v == "issue");
    if (issue && args.len() != 8) || (!issue && (args.len() != 5 || args[1] != "install")) {
        return Err(bad());
    }
    let original = Bootstrap::decode(&Zeroizing::new(read(
        Path::new(&args[2]),
        pndr_mailbox::s23_bootstrap::MAX_BYTES,
    )?))
    .map_err(|_| bad())?;
    let first = original.configs.first().ok_or_else(bad)?;
    let (floor, stage) = if issue {
        (Path::new(&args[4]), Path::new(&args[5]))
    } else {
        (Path::new(&args[3]), Path::new(&args[4]))
    };
    let issuance = if issue {
        if args[6] != "now" {
            return Err(bad());
        }
        let lifetime = args[7]
            .to_str()
            .ok_or_else(bad)?
            .parse::<u64>()
            .map_err(|_| bad())?;
        if lifetime == 0 || lifetime > 86400 {
            return Err(bad());
        }
        Some((Path::new(&args[3]), lifetime))
    } else {
        None
    };
    action(
        issue,
        &first.binding,
        &first.manifest,
        &original.directory,
        issuance,
        floor,
        stage,
    )?;
    println!(
        "AUTHORITY_RENEWAL {} PASS",
        if issue { "STAGED" } else { "INSTALLED" }
    );
    Ok(())
}
/// The retained original issuer's home is the administrative authority
/// boundary. Consumer floor/output paths never select a signing journal.
fn issuer_namespace(issuer: &Path, original: &[u8]) -> io::Result<(std::path::PathBuf, String)> {
    let home = issuer.parent().ok_or_else(bad)?.to_path_buf();
    let digest = pndr_mailbox::pndr_private_routes::signed_digest(original).map_err(|_| bad())?;
    let scope = digest
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    Ok((home, scope))
}
fn action(
    issue: bool,
    binding: &pndr_mailbox::pndr_private_routes::Binding,
    manifest: &[u8],
    directory: &[u8],
    issuance: Option<(&Path, u64)>,
    floor: &Path,
    stage: &Path,
) -> io::Result<()> {
    use std::{
        fs::OpenOptions,
        os::{
            fd::AsRawFd,
            unix::fs::{MetadataExt, OpenOptionsExt},
        },
    };
    // The original issuer home + original enrollment/manifest identity choose
    // the journal. Consumer floor/output paths cannot create another signer
    // history. The lock precedes secret loading or signature creation.
    if stage == floor {
        return Err(bad());
    }
    let namespace = if issue {
        Some(issuer_namespace(issuance.ok_or_else(bad)?.0, manifest)?)
    } else {
        None
    };
    let _issuer_lock = if let Some((home, scope)) = &namespace {
        let path = home.join(format!("authority-{scope}-issuance-lock"));
        s::read(&path, 0)?; // Check private issuer home without reading its key.
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        let m = lock.metadata()?;
        if !m.is_file()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o7777 != 0o600
            || unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0
        {
            return Err(bad());
        }
        Some(lock)
    } else {
        None
    };
    let now = timestamp()?;
    let old_raw = s::read(floor, a::MAX_BYTES)?;
    let old = old_raw
        .as_ref()
        .map(|raw| a::Bundle::decode(raw).map_err(|_| bad()))
        .transpose()?;
    let existing = s::read(stage, a::MAX_BYTES)?;
    let staged = if issue {
        if existing.is_some() && existing.as_deref() == old_raw.as_deref() {
            let candidate =
                a::Bundle::decode(existing.as_ref().ok_or_else(bad)?).map_err(|_| bad())?;
            a::check(binding, manifest, directory, old.as_ref(), &candidate, now)
                .map_err(|_| bad())?;
            return Ok(());
        }
        let previous = old
            .as_ref()
            .map(|v| v.terminal())
            .transpose()
            .map_err(|_| bad())?
            .unwrap_or(manifest);
        let previous = pndr_mailbox::pndr_private_routes::Manifest::parse(
            &previous[..previous.len().checked_sub(64).ok_or_else(bad)?],
        )
        .map_err(|_| bad())?;
        let sequence = previous.sequence.checked_add(1).ok_or_else(bad)?;
        let (home, scope) = namespace.as_ref().ok_or_else(bad)?;
        let canonical = home.join(format!("authority-{scope}-issued-{sequence}"));
        let retained_issue = s::read(&canonical, a::MAX_BYTES)?.or(s::read(
            &canonical.with_extension("authority-stage"),
            a::MAX_BYTES,
        )?);
        let bytes = if let Some(raw) = retained_issue {
            raw
        } else if let Some(raw) = existing.clone() {
            raw
        } else {
            let (issuer_path, lifetime) = issuance.ok_or_else(bad)?;
            let seed = Zeroizing::new(read(issuer_path, 32)?);
            let seed: &[u8; 32] = seed.as_slice().try_into().map_err(|_| bad())?;
            let key = SigningKey::from_bytes(seed);
            a::issue(
                binding,
                manifest,
                directory,
                old.as_ref(),
                &key,
                now,
                lifetime,
            )
            .map_err(|_| bad())?
            .encode()
            .map_err(|_| bad())?
        };
        if existing.as_ref().is_some_and(|raw| raw != &bytes) {
            return Err(bad());
        }
        let candidate = a::Bundle::decode(&bytes).map_err(|_| bad())?;
        let terminal = candidate.terminal().map_err(|_| bad())?;
        if pndr_mailbox::pndr_private_routes::Manifest::parse(&terminal[..terminal.len() - 64])
            .map_err(|_| bad())?
            .sequence
            != sequence
        {
            return Err(bad());
        }
        a::check(binding, manifest, directory, old.as_ref(), &candidate, now).map_err(|_| bad())?;
        s::accept(&canonical, &bytes, a::MAX_BYTES, |retained| {
            if retained.is_some_and(|raw| raw != bytes.as_slice()) {
                return Err(bad());
            }
            Ok(())
        })?;
        s::accept(stage, &bytes, a::MAX_BYTES, |retained| {
            if retained.is_some_and(|raw| raw != bytes.as_slice()) {
                return Err(bad());
            }
            Ok(())
        })?;
        bytes
    } else {
        existing.ok_or_else(bad)?
    };
    let candidate = a::Bundle::decode(&staged).map_err(|_| bad())?;
    a::check(binding, manifest, directory, old.as_ref(), &candidate, now).map_err(|_| bad())?;
    if !issue {
        s::accept(floor, &staged, a::MAX_BYTES, |retained| {
            let old = retained
                .map(a::Bundle::decode)
                .transpose()
                .map_err(|_| bad())?;
            a::check(binding, manifest, directory, old.as_ref(), &candidate, now).map_err(|_| bad())
        })?;
    }
    Ok(())
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("AUTHORITY_RENEWAL_REFUSED")));
    if std::panic::catch_unwind(run)
        .unwrap_or_else(|_| Err(bad()))
        .is_err()
    {
        eprintln!("AUTHORITY_RENEWAL_REFUSED");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::Signer;
    use pndr_mailbox::{pndr_directory as directory, pndr_private_routes as routes};
    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    fn fixture() -> (routes::Binding, Vec<u8>, Vec<u8>) {
        let binding =
            routes::Binding::new([7; 32], [8; 32], [9; 32], key(1).verifying_key().to_bytes())
                .unwrap();
        let onion = format!("{}d.onion", "a".repeat(55));
        let route = routes::Route::new(
            routes::RouteRole::Directory,
            binding.directory_key,
            "service-directory".into(),
            onion,
            86,
            vec![3],
        )
        .unwrap();
        let m = routes::Manifest::new(binding.clone(), 1, [0; 32], 100, 200, vec![route]).unwrap();
        let mut signed = m.encode().unwrap();
        let sig = key(1).sign(&routes::signature_message(&signed).unwrap());
        signed.extend(sig.to_bytes());
        let d = directory::Roster {
            network: binding.network,
            directory_key: binding.directory_key,
            generation: 1,
            not_before: 100,
            expires_at: 200,
            services: std::array::from_fn(|slot| {
                let public_key = key(slot as u8 + 2).verifying_key().to_bytes();
                directory::Descriptor {
                    slot: slot as u8,
                    service: directory::service_id(&public_key),
                    public_key,
                    protocol: directory::MAILBOX_PROTOCOL,
                    suite: directory::ED25519_SHA256_SUITE,
                    operator: "laboratory".into(),
                    failure_domain: format!("domain-{slot}"),
                    endpoint: format!("provider-{slot}"),
                    limits: directory::Limits {
                        objects: 64,
                        bytes: 262144,
                        object_bytes: 65536,
                        catalog_records: 128,
                        control_records: 64,
                        migration_records: 32,
                        completion_objects: 16,
                        completion_bytes: 65536,
                        retention_seconds: 3600,
                    },
                }
            }),
        };
        let mut dir = d.encode().unwrap();
        let sig = key(1).sign(&directory::signature_message(&dir).unwrap());
        dir.extend(sig.to_bytes());
        (binding, signed, dir)
    }

    #[test]
    fn disposable_operator_issue_exact_retry_install_and_reopen() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let (binding, manifest, directory) = fixture();
        let root = std::env::temp_dir().join(format!("cec-issuer-renewal-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let issuer = root.join("issuer");
        s::accept(&issuer, &[1; 32], 32, |_| Ok(())).unwrap();
        let floor = root.join("authority-floor");
        let stage = root.join("successor");
        action(
            true,
            &binding,
            &manifest,
            &directory,
            Some((&issuer, 3600)),
            &floor,
            &stage,
        )
        .unwrap();
        let exact = read(&stage, a::MAX_BYTES).unwrap();
        assert!(s::read(&floor, a::MAX_BYTES).unwrap().is_none());
        action(
            true,
            &binding,
            &manifest,
            &directory,
            Some((&issuer, 3600)),
            &floor,
            &stage,
        )
        .unwrap();
        assert_eq!(read(&stage, a::MAX_BYTES).unwrap(), exact);
        let alternate = root.join("alternate-successor");
        // Same sequence + different filename/lifetime reuses the canonical bytes
        // before attempting to load a signer. A changed wall second is harmless.
        let missing_issuer = root.join("not-a-signer");
        let issued_at = timestamp().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(1100));
        assert!(timestamp().unwrap() > issued_at);
        action(
            true,
            &binding,
            &manifest,
            &directory,
            Some((&missing_issuer, 1)),
            &floor,
            &alternate,
        )
        .unwrap();
        assert_eq!(read(&alternate, a::MAX_BYTES).unwrap(), exact);
        assert_eq!(
            read(
                &root.join(format!(
                    "authority-{}-issued-2",
                    issuer_namespace(&issuer, &manifest).unwrap().1
                )),
                a::MAX_BYTES
            )
            .unwrap(),
            exact
        );
        let other = root.join("other-consumer");
        fs::create_dir(&other).unwrap();
        fs::set_permissions(&other, fs::Permissions::from_mode(0o700)).unwrap();
        let other_floor = other.join("authority-floor");
        let other_stage = other.join("successor");
        action(
            true,
            &binding,
            &manifest,
            &directory,
            Some((&issuer, 1)),
            &other_floor,
            &other_stage,
        )
        .unwrap();
        assert_eq!(read(&other_stage, a::MAX_BYTES).unwrap(), exact);
        assert!(s::read(&other_floor, a::MAX_BYTES).unwrap().is_none());
        assert!(
            !other
                .join(format!(
                    "authority-{}-issued-2",
                    issuer_namespace(&issuer, &manifest).unwrap().1
                ))
                .exists()
        );
        action(false, &binding, &manifest, &directory, None, &floor, &stage).unwrap();
        assert_eq!(read(&floor, a::MAX_BYTES).unwrap(), exact);
        action(false, &binding, &manifest, &directory, None, &floor, &stage).unwrap();
        assert_eq!(read(&floor, a::MAX_BYTES).unwrap(), exact);
        fs::remove_dir_all(root).unwrap();
    }
}
