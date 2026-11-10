//! Explicit S05 genuine witness. No actor, financial writer or recovery route.
//! The isolated selector runs only through the source-denied bwrap controller.
use crate::wallet_recovery_package::{
    OfflineChecker,
    portable::{self, MethodDescriptor, MethodMaterial, PortablePlan},
    records::{ApprovalRecord, IntendedRecord},
};
use crate::{Result, WalletError, pndr_owner_setup as setup};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};
use zeroize::Zeroizing;
#[path = "wallet_s05_provider_bridge.rs"]
mod provider_bridge;

fn need(value: bool) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(WalletError::RecoveryGuarded)
    }
}
fn selected_path(name: &str) -> Result<PathBuf> {
    let path = PathBuf::from(std::env::var_os(name).ok_or(WalletError::Request)?);
    need(path.is_absolute())?;
    Ok(path)
}
fn json<T: for<'a> serde::Deserialize<'a>>(path: &Path) -> Result<T> {
    serde_json::from_slice(&setup::read(path, 1024 * 1024)?).map_err(|_| WalletError::Artifact)
}
fn random() -> [u8; 32] {
    use rand_core::{OsRng, RngCore};
    let mut value = [0; 32];
    OsRng.fill_bytes(&mut value);
    value
}
fn hardware() -> Result<crate::native_hardware::DeviceHint> {
    use crate::native_hardware::NativeHardware;
    let mut found = NativeHardware::discover().map_err(WalletError::Hardware)?;
    need(found.len() == 1)?;
    let hint = found.pop().ok_or(WalletError::RecoveryGuarded)?;
    let info = NativeHardware::inspect(&hint).map_err(WalletError::Hardware)?;
    need(
        info.firmware_version == Some(0x050704)
            && info.ctap2
            && info.hmac_secret
            && info.client_pin_set
            && info.es256
            && (info.library_path.ends_with("libfido2.so.1.14.0")
                || info.library_path.ends_with("libfido2.so.1")),
    )?;
    Ok(hint)
}
/// This is fresh package purpose. A prior local unlock result is never accepted.
fn opening_material(
    plan: &PortablePlan,
    method: &str,
    opening: &crate::native_session::PortableOpening,
) -> Result<MethodMaterial> {
    opening.check_pending()?;
    let operation = random();
    let deadline = opening.deadline();
    let descriptor = plan
        .methods()
        .find(|d| {
            matches!(
                (method, d),
                ("password", MethodDescriptor::Password { .. })
                    | ("passkey", MethodDescriptor::Passkey(_))
                    | ("hardware", MethodDescriptor::Hardware(_))
            )
        })
        .ok_or(WalletError::RecoveryGuarded)?;
    match descriptor {
        MethodDescriptor::Password { slot, .. } => Ok(MethodMaterial::Password {
            slot: *slot,
            password: setup::read(Path::new("/inputs/password"), 1024)?,
        }),
        MethodDescriptor::Hardware(descriptor) => {
            let worker = crate::native_hardware::PackageHardwareWorker::authenticate(
                descriptor.clone(),
                operation,
                deadline,
                hardware()?,
                plan.context_commitment(),
            )
            .map_err(WalletError::Hardware)?;
            while !worker.is_finished() {
                if let Err(error) = opening.check_pending() {
                    worker.cancel();
                    drop(worker);
                    return Err(error);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let material = worker.join().map_err(WalletError::Hardware)?;
            opening.check_pending()?;
            Ok(MethodMaterial::Hardware {
                descriptor: descriptor.clone(),
                material,
                operation,
            })
        }
        MethodDescriptor::Passkey(descriptor) => {
            use crate::native_passkey::{BrowserProfile, CeremonyPurpose, PackagePasskeyWorker};
            let bridge = provider_bridge::Bridge::new(&selected_path("CEC_S05_PROVIDER_SOCKET")?)?;
            let profile = BrowserProfile::new(
                selected_path("CEC_S05_CHROME")?,
                selected_path("CEC_S05_PROFILE")?,
            )
            .map_err(WalletError::Passkey)?
            .with_context(1, plan.context_commitment(), CeremonyPurpose::PackageOpen)
            .with_package_proxy(bridge.address())
            .map_err(WalletError::Passkey)?;
            let worker = PackagePasskeyWorker::authenticate(
                descriptor.clone(),
                operation,
                deadline,
                profile,
                plan.context_commitment(),
            )
            .map_err(WalletError::Passkey)?;
            while !worker.is_finished() {
                if let Err(error) = opening.check_pending() {
                    worker.cancel();
                    drop(worker);
                    return Err(error);
                }
                std::thread::sleep(Duration::from_millis(20));
            }
            let material = worker.join().map_err(WalletError::Passkey)?;
            opening.check_pending()?;
            drop(bridge);
            Ok(MethodMaterial::Passkey {
                descriptor: descriptor.clone(),
                material,
                operation,
            })
        }
    }
}

#[test]
#[ignore = "explicit scripts/wallet-w04-w05-s05.py source-denied import only"]
fn isolated_import() -> Result<()> {
    need(std::env::var("CEC_S05_ISOLATED").as_deref() == Ok("1"))?;
    need(unsafe { libc::getpid() } <= 2)?;
    // Check every inherited FD, not merely the usual low descriptor range.
    let descriptors = fs::read_dir("/proc/self/fd").map_err(|_| WalletError::Io)?;
    let mut open = Vec::new();
    for descriptor in descriptors {
        let descriptor = descriptor.map_err(|_| WalletError::Io)?;
        if let Ok(fd) = descriptor.file_name().to_string_lossy().parse::<i32>() {
            open.push(fd);
        }
    }
    // read_dir's own FD is closed now; no source/provider handle is inherited.
    for fd in open.into_iter().filter(|fd| *fd > 2) {
        need(unsafe { libc::fcntl(fd, libc::F_GETFD) } == -1)?;
    }
    let host_pid: u32 = std::env::var("CEC_S05_HOST_PID")
        .map_err(|_| WalletError::Request)?
        .parse()
        .map_err(|_| WalletError::Request)?;
    need(host_pid > 2)?;
    let denied: Vec<String> =
        serde_json::from_str(&std::env::var("CEC_S05_DENIED").map_err(|_| WalletError::Request)?)
            .map_err(|_| WalletError::Request)?;
    need(!denied.is_empty() && denied.len() <= 128)?;
    for path in &denied {
        need(
            path.starts_with('/') && fs::File::open(path).is_err() && fs::read_dir(path).is_err(),
        )?;
        for pid in [host_pid, 1] {
            need(
                fs::File::open(format!("/proc/{pid}/root{path}")).is_err()
                    && fs::read_dir(format!("/proc/{pid}/root{path}")).is_err(),
            )?;
        }
    }
    let method = std::env::var("CEC_S05_METHOD").map_err(|_| WalletError::Request)?;
    use std::os::unix::fs::MetadataExt;
    let host_net: u64 = std::env::var("CEC_S05_HOST_NET_NS")
        .map_err(|_| WalletError::Request)?
        .parse()
        .map_err(|_| WalletError::Request)?;
    need(
        fs::metadata("/proc/self/ns/net")
            .map_err(|_| WalletError::Io)?
            .ino()
            != host_net,
    )?;
    if let Ok(display) = std::env::var("CEC_S05_HOST_X_DISPLAY") {
        use std::os::linux::net::SocketAddrExt;
        let address = std::os::unix::net::SocketAddr::from_abstract_name(format!(
            "/tmp/.X11-unix/X{display}"
        ))
        .map_err(|_| WalletError::Request)?;
        need(std::os::unix::net::UnixStream::connect_addr(&address).is_err())?;
    }
    {
        let interfaces = fs::read_to_string("/proc/net/dev").map_err(|_| WalletError::Io)?;
        need(
            interfaces
                .lines()
                .skip(2)
                .all(|l| l.split(':').next().unwrap_or("").trim() == "lo"),
        )?;
    }
    let scratch = selected_path("CEC_S05_SCRATCH")?;
    setup::private_directory(&scratch)?;
    let scratch_name = std::ffi::CString::new(scratch.as_os_str().as_encoded_bytes())
        .map_err(|_| WalletError::Request)?;
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::statfs(scratch_name.as_ptr(), &mut filesystem) } == 0
            && filesystem.f_type == libc::TMPFS_MAGIC,
    )?;
    need(fs::read_dir(&scratch).map_err(|_| WalletError::Io)?.count() == 0)?;
    // These are independently retained inputs, distinct from package self-description.
    let plan = PortablePlan::decode(&setup::read(Path::new("/inputs/plan"), 65536)?)?;
    let intended = json::<IntendedRecord>(Path::new("/inputs/intended"))?.intended()?;
    let approval = json::<ApprovalRecord>(Path::new("/inputs/approval"))?.approval()?;
    let worker = selected_path("CEC_S05_WORKER")?;
    let selected_hash = std::env::var("CEC_S05_WORKER_SHA256").map_err(|_| WalletError::Request)?;
    let worker_hash: [u8; 32] = hex::decode(&selected_hash)
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    need(
        <[u8; 32]>::from(Sha256::digest(
            fs::read(&worker).map_err(|_| WalletError::Io)?,
        )) == worker_hash,
    )?;
    let checker = OfflineChecker {
        worker: crate::pndr_recovery_kit::ArchiveWorkerPin {
            path: worker,
            sha256: worker_hash,
        },
        workspace: scratch.clone(),
    };
    let saved = Path::new("/inputs/package");
    let saved_plan = portable::saved_plan(saved)?;
    need(saved_plan.encode() == plan.encode())?;
    let opening = crate::native_session::NativeWallet::begin_portable_open(plan.package_id())?;
    let _opening_lifecycle = opening.lifecycle_handle();
    need(opening.timers() == crate::native_session::SessionTimers::default())?;
    let imported = opening.finish(|opening| {
        let material = opening_material(&plan, &method, opening)?;
        opening.check_pending()?;
        portable::import_file(saved, &plan, material, &intended, &approval, &checker)
    })?;
    need(
        imported.summary() == &approval
            && imported.status() == "INACTIVE_IMPORT"
            && !imported.captured_accounts().is_empty()
            && imported.later_account_count().is_none(),
    )?;
    need(fs::read_dir(&scratch).map_err(|_| WalletError::Io)?.count() == 0)?;
    let output = serde_json::json!({"schema":"cec-w04-w05-s05-inactive-import-v1",
        "status":imported.status(), "method":method, "accounts":imported.captured_accounts().len(),
        "later_accounts":"Unknown", "source_access_denied":true, "host_proc_denied":true,
        "inherited_source_fds":0, "activation_outputs":0, "actor":false, "writer":false,
        "fence":false, "allocation":false, "ciphertext_sha256":hex::encode(imported.ciphertext_digest())});
    let raw = Zeroizing::new(serde_json::to_vec(&output).map_err(|_| WalletError::Artifact)?);
    setup::write_new(&Path::new("/output").join("import-result.json"), &raw)?;
    Ok(())
}

fn save_exact(path: &Path, bytes: &[u8]) -> Result<()> {
    if path.exists() {
        need(setup::read(path, 1024 * 1024)?.as_slice() == bytes)
    } else {
        setup::write_new(path, bytes)
    }
}

/// Independently selected unchanged original-kit checker. This witness never
/// opens a chain fixture or derives current proof parameters. Only the pinned
/// original-kit checker executes.
fn retained_original_checker() -> Result<crate::pndr_recovery_kit::ArchiveWorkerPin> {
    const EXPECTED: &str = "ce4eb734861a4057f600051e77eeb25e395a5e1d8453445338ce00cc68c36b82";
    let roles_path = selected_path("CEC_S01B_ROLES")?;
    // Original role manifests are public provenance, not mode0600 custody.
    // Bound the read itself rather than requiring a new copied private record.
    use std::io::Read;
    let mut raw = Vec::new();
    fs::File::open(&roles_path)
        .map_err(|_| WalletError::Io)?
        .take(262145)
        .read_to_end(&mut raw)
        .map_err(|_| WalletError::Io)?;
    need(raw.len() <= 262144)?;
    let roles: serde_json::Value =
        serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    need(roles["schema"] == "cec-wallet-w04-w05-s01b-artifacts-v1")?;
    let role = &roles["roles"]["archive"];
    need(role["sha256_hex"] == EXPECTED)?;
    let path = PathBuf::from(role["path"].as_str().ok_or(WalletError::Artifact)?);
    need(
        path.is_absolute()
            && fs::canonicalize(&path).map_err(|_| WalletError::Permissions)? == path
            && path.file_name().and_then(|p| p.to_str()) == Some(EXPECTED),
    )?;
    let sha256: [u8; 32] = hex::decode(EXPECTED)
        .map_err(|_| WalletError::Artifact)?
        .try_into()
        .map_err(|_| WalletError::Artifact)?;
    need(
        <[u8; 32]>::from(Sha256::digest(
            fs::read(&path).map_err(|_| WalletError::Io)?,
        )) == sha256,
    )?;
    Ok(crate::pndr_recovery_kit::ArchiveWorkerPin { path, sha256 })
}

/// Explicit source operation over the intact S01B original; the enclosing
/// trusted launcher must bind its original logical paths read-only. The new
/// destination holds only ciphertext and independently retained public trust.
#[test]
#[ignore = "genuine S01B custody + owner GPM/second-key UI; explicit S05 source launcher only"]
fn retained_source_export() -> Result<()> {
    use crate::{
        native_hardware::PackageHardwareDescriptor,
        native_passkey::{CeremonyPurpose, PackagePasskeyDescriptor},
        native_session::NativeWallet,
        protected_setup::{Credential, ProtectedSetup},
    };
    need(std::env::var("CEC_S05_SOURCE").as_deref() == Ok("1"))?;
    let output = selected_path("CEC_S05_OUTPUT")?;
    setup::private_directory(&output)?;
    let archive = retained_original_checker()?;
    let directory = Path::new(cec_core::pndr_wallet_s01b_binding::RUN_ROOT).join("retained/v");
    let vault_id = cec_abci::local_custody::read_marker(&directory)
        .map_err(|_| WalletError::Permissions)?
        .ok_or(WalletError::RecoveryGuarded)?;
    // Existing source-owned fixture credential, never copied to package inputs,
    // argv, environment, logs or a private credential sidecar.
    let current = || Credential::Password {
        slot: [0x53; 16],
        password: b"S01B independent fixture password",
    };
    let source = ProtectedSetup::open(&directory, vault_id, current())?;
    let request = setup::CreateWallet {
        command_id: [0x51; 16],
        directory: directory.join("account"),
        transport: crate::pndr_recovery_kit::TransportMode::Off,
    };
    if std::env::var("CEC_S05_CAPTURE_PREFLIGHT").as_deref() == Ok("1") {
        let checker = OfflineChecker {
            worker: archive,
            workspace: selected_path("CEC_S05_SCRATCH")?,
        };
        let capture = source.capture_portable(current(), &request, random(), &checker)?;
        capture.recheck()?;
        println!(
            "S05_CAPTURE_PREFLIGHT PASS accounts={} factors={} known_uncovered={}",
            capture.captured_accounts().len(),
            capture.preview().accounts.len(),
            capture.preview().known_uncovered.len()
        );
        return Ok(());
    }
    drop(source);
    let checker = OfflineChecker {
        worker: archive,
        workspace: selected_path("CEC_S05_SCRATCH")?,
    };
    let destination = output.join("recovery.cecrp");
    let plan_file = output.join("plan");
    let resume = std::env::var("CEC_S05_RESUME").as_deref() == Ok("1");
    let plan = if resume {
        PortablePlan::decode(&setup::read(&plan_file, 65536)?)?
    } else {
        need(!plan_file.exists())?;
        let package_id = portable::random_package_id()?;
        let passkey_source = selected_path("CEC_S05_LOCAL_PASSKEY")?;
        let hardware_source = selected_path("CEC_S05_LOCAL_HARDWARE")?;
        let passkey =
            ProtectedSetup::locked_passkey_descriptor(&passkey_source, [91; 32], [92; 16], false)?;
        let hardware = ProtectedSetup::locked_hardware_descriptor(
            &hardware_source,
            [81; 32],
            [82; 16],
            false,
        )?;
        PortablePlan::new(
            package_id,
            vec![
                MethodDescriptor::password([1; 16])?,
                MethodDescriptor::Passkey(
                    PackagePasskeyDescriptor::reuse(&passkey, package_id, [2; 16])
                        .map_err(WalletError::Passkey)?,
                ),
                MethodDescriptor::Hardware(
                    PackageHardwareDescriptor::reuse(&hardware, package_id, [3; 16])
                        .map_err(WalletError::Hardware)?,
                ),
            ],
        )?
    };
    // Readiness has already occurred in the launcher, outside this exact action.
    let opening = NativeWallet::begin_open(&directory, vault_id)?;
    let _opening_lifecycle = opening.lifecycle_handle();
    let (native, session) = opening.open_methods(current())?;
    let _native_lifecycle = native.lifecycle_handle();
    need(native.timers() == crate::native_session::SessionTimers::default())?;
    let action = if resume {
        native.resume_portable_recovery(
            &session,
            current(),
            &request,
            plan.package_id(),
            &output,
            &checker,
        )?
    } else {
        native.prepare_portable_recovery(
            &session,
            current(),
            &request,
            plan.clone(),
            &destination,
            &checker,
        )?
    };
    need(action.portable_plan().encode() == plan.encode())?;
    save_exact(&plan_file, &plan.encode())?;
    save_exact(
        &output.join("intended"),
        &serde_json::to_vec(&IntendedRecord::new(action.intended_capture()))
            .map_err(|_| WalletError::Artifact)?,
    )?;
    save_exact(
        &output.join("approval"),
        &serde_json::to_vec(&ApprovalRecord::new(action.recovery_preview()))
            .map_err(|_| WalletError::Artifact)?,
    )?;
    let digest = native.export_portable_recovery(
        &session,
        action,
        current(),
        &request,
        &checker,
        |plan, deadline, check| {
            let mut materials = Vec::new();
            for descriptor in plan.methods() {
                check()?;
                let operation = random();
                let material = match descriptor {
                    MethodDescriptor::Password { slot, .. } => MethodMaterial::Password {
                        slot: *slot,
                        password: setup::read(&selected_path("CEC_S05_PACKAGE_PASSWORD")?, 1024)?,
                    },
                    MethodDescriptor::Hardware(descriptor) => {
                        let worker = crate::native_hardware::PackageHardwareWorker::authenticate(
                            descriptor.clone(),
                            operation,
                            deadline,
                            hardware()?,
                            plan.context_commitment(),
                        )
                        .map_err(WalletError::Hardware)?;
                        while !worker.is_finished() {
                            if let Err(error) = check() {
                                worker.cancel();
                                drop(worker);
                                return Err(error);
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        MethodMaterial::Hardware {
                            descriptor: descriptor.clone(),
                            operation,
                            material: worker.join().map_err(WalletError::Hardware)?,
                        }
                    }
                    MethodDescriptor::Passkey(descriptor) => {
                        let profile = crate::native_passkey::BrowserProfile::new(
                            selected_path("CEC_S05_CHROME")?,
                            selected_path("CEC_S05_PROFILE")?,
                        )
                        .map_err(WalletError::Passkey)?
                        .with_context(
                            1,
                            plan.context_commitment(),
                            CeremonyPurpose::PackageDerive,
                        );
                        let worker = crate::native_passkey::PackagePasskeyWorker::authenticate(
                            descriptor.clone(),
                            operation,
                            deadline,
                            profile,
                            plan.context_commitment(),
                        )
                        .map_err(WalletError::Passkey)?;
                        while !worker.is_finished() {
                            if let Err(error) = check() {
                                worker.cancel();
                                drop(worker);
                                return Err(error);
                            }
                            std::thread::sleep(Duration::from_millis(20));
                        }
                        MethodMaterial::Passkey {
                            descriptor: descriptor.clone(),
                            operation,
                            material: worker.join().map_err(WalletError::Passkey)?,
                        }
                    }
                };
                check()?;
                materials.push(material);
            }
            Ok(materials)
        },
    )?;
    if std::env::var("CEC_S05_STOP_AFTER_PUBLISH").as_deref() == Ok("1") {
        eprintln!(
            "S05_FAILPOINT PUBLISHED_UNCHECKED exact candidate retained; no saved readback performed"
        );
        return Err(WalletError::RecoveryGuarded);
    }
    // Publication is deliberately UNCHECKED until the three separate processes
    // freshly open this exact saved descriptor without any source authority.
    let result = serde_json::json!({"schema":"cec-w04-w05-s05-source-export-v1", "status":"SAVED_UNCHECKED",
        "ciphertext_sha256":hex::encode(digest), "advertised_methods":["password","passkey","hardware"],
        "actor":false,"writer":false,"fence":false,"allocation":false});
    save_exact(
        &output.join("export-result.json"),
        &serde_json::to_vec(&result).map_err(|_| WalletError::Artifact)?,
    )?;
    Ok(())
}
