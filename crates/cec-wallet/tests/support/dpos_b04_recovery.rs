//! Ordinary linked FullWallet recovery under the launcher's source denial.
//! All account, package and worker expectations are retained before loss. No
//! source custody, private getter, wallet source inclusion or clock seam is used.
use cec_wallet::{
    interactive_authority::Session,
    native_catalog::{NativeCatalog, RecoveredMasterOwner, RecoveredMasterWallet},
    native_chain_trust::NativeTrustInput,
    native_restore_staging::{RestoreExpectations, RestoreOpening, StagedRestore},
    native_session::NativeWallet,
    pndr_owner_restore::OwnerRestoreRequest,
    pndr_owner_runtime::OwnerRuntimeConfig,
    pndr_owner_setup::CreateWallet,
    pndr_recovery_kit::{ExpectedKitAccount, OriginalServiceInputs},
    protected_setup::Credential,
    wallet_recovery_package::{
        OfflineChecker,
        portable::{MethodMaterial, PortablePlan},
    },
};
use cec_wallet_keys::DerivationPath;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};
use zeroize::Zeroizing;

/// The pin is selected by the host from the independently retained capture,
/// never calculated by the receiver from the candidate it is asked to trust.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RetainedPin {
    pub path: PathBuf,
    pub sha256: [u8; 32],
}
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SavedRecovery {
    pub package: PathBuf,
    pub expectations: RetainedPin,
    /// Historical copied path-bound export, not selected portable material.
    pub card: RetainedPin,
    pub companion: RetainedPin,
    /// Exact existing source files selected before denial. The launcher hides
    /// the whole source trees; these probes verify the receiver's namespace.
    pub source_wallet_probe: PathBuf,
    pub original_validator_probe: PathBuf,
}
pub struct RecoverySelection {
    pub destination_vault: PathBuf,
    pub vault_id: [u8; 32],
    pub stage_operation: [u8; 32],
    pub owner_operation: [u8; 32],
    pub slot: [u8; 16],
    pub account: DerivationPath,
    pub catalog_endpoints: [PathBuf; 2],
}

fn read_private(path: &Path, maximum: usize) -> Zeroizing<Vec<u8>> {
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .expect("retained private input available");
    let metadata = file.metadata().unwrap();
    assert!(metadata.is_file());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.mode() & 0o077, 0);
    assert_eq!(metadata.nlink(), 1);
    assert!(metadata.len() <= maximum as u64);
    let mut bytes = Zeroizing::new(Vec::new());
    file.take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .unwrap();
    assert!(bytes.len() <= maximum);
    bytes
}
fn pinned_private(pin: &RetainedPin, maximum: usize) -> Zeroizing<Vec<u8>> {
    let bytes = read_private(&pin.path, maximum);
    assert_eq!(<[u8; 32]>::from(Sha256::digest(&bytes)), pin.sha256);
    bytes
}
fn publish_private(path: &Path, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
/// One destination-owned imported coordinator. Provider mode 2 remains owned
/// by the outer service invocation; mode 3 starts no provider or new enrollment.
pub struct SavedCoordinator {
    child: Option<std::process::Child>,
    cleanup_deadline: Instant,
    _inputs: OriginalServiceInputs,
}
impl SavedCoordinator {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        inputs: OriginalServiceInputs,
        archive: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin,
        coordinator: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin,
        label: &str,
        deadline: Instant,
    ) -> Self {
        use std::os::unix::{fs::FileTypeExt, process::CommandExt};
        let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
        let (owner, index) = if inputs.directory() == root.join("imports/p/originals") {
            ("p", 0)
        } else {
            assert_eq!(inputs.directory(), root.join("imports/q/originals"));
            ("q", 1)
        };
        assert!(
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        );
        assert!(Instant::now() < deadline);
        let socket = root.join(owner).join("c.sock");
        if let Ok(before) = fs::symlink_metadata(&socket) {
            assert!(before.file_type().is_socket());
            assert_eq!(before.uid(), unsafe { libc::geteuid() });
            assert_eq!(before.mode() & 0o7777, 0o600);
            let pinned = cec_core::local_socket::PinnedSocketPath::new(&socket).unwrap();
            let error = std::os::unix::net::UnixStream::connect(pinned.kernel_path())
                .expect_err("live coordinator has a different cleanup owner");
            assert_eq!(error.kind(), std::io::ErrorKind::ConnectionRefused);
            pinned.check_current().unwrap();
            let after = fs::symlink_metadata(&socket).unwrap();
            assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
            fs::remove_file(&socket).unwrap();
        }
        let mut plan = b"PNDRW03STAGE\x01".to_vec();
        plan.push(3);
        for path in [root.to_owned(), root.join("clock"), archive.path.clone()] {
            let bytes = path.as_os_str().as_encoded_bytes();
            plan.extend(u32::try_from(bytes.len()).unwrap().to_be_bytes());
            plan.extend(bytes);
        }
        plan.extend(archive.sha256);
        plan.extend([1, index]);
        let plan_path = root.join(format!("native/imported-services-{owner}.plan"));
        if plan_path.exists() {
            assert_eq!(read_private(&plan_path, 16384).as_slice(), plan);
        } else {
            publish_private(&plan_path, &plan);
        }
        let mut executable = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&coordinator.path)
            .unwrap();
        let metadata = executable.metadata().unwrap();
        assert!(
            metadata.is_file()
                && metadata.mode() & 0o022 == 0
                && metadata.len() <= 512 * 1024 * 1024
        );
        let mut bytes = Vec::new();
        executable.read_to_end(&mut bytes).unwrap();
        assert_eq!(<[u8; 32]>::from(Sha256::digest(&bytes)), coordinator.sha256);
        let log = |kind: &str| {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join(format!(
                    "native/imported-coordinator-{owner}-{label}.{kind}"
                )))
                .unwrap()
        };
        let mut command = std::process::Command::new(&coordinator.path);
        command
            .args([
                std::ffi::OsStr::new("--local-current"),
                plan_path.as_os_str(),
            ])
            .env_clear()
            .env("LANG", "C")
            .env("LC_ALL", "C")
            .env("TMPDIR", "/tmp")
            .env("RAYON_NUM_THREADS", "4")
            .stdin(std::process::Stdio::null())
            .stdout(log("stdout"))
            .stderr(log("stderr"));
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut owned = Self {
            child: Some(command.spawn().unwrap()),
            cleanup_deadline: tail_cleanup_deadline(),
            _inputs: inputs,
        };
        loop {
            assert!(
                Instant::now() < deadline,
                "imported coordinator exceeded original action deadline"
            );
            assert!(
                owned.child.as_mut().unwrap().try_wait().unwrap().is_none(),
                "imported coordinator stopped; retain complete original diagnostics"
            );
            if coordinator_ready(&socket, deadline) {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        owned
    }
    #[allow(clippy::too_many_arguments)]
    pub fn start_bob(
        wallet: &NativeWallet,
        session: &Session,
        slot: [u8; 16],
        password: &[u8],
        binding: &cec_wallet::wallet_accounts::AccountBinding,
        request: &CreateWallet,
        env: &cec_wallet::pndr_owner_setup::SetupEnvironment<'_>,
        expected: &ExpectedKitAccount,
        coordinator: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin,
        label: &str,
        deadline: Instant,
    ) -> Self {
        assert_eq!(
            request.directory,
            Path::new(cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT)
        );
        let inputs = wallet
            .materialize_original_services(
                session,
                credential(slot, password),
                binding,
                request,
                env,
                expected,
            )
            .unwrap();
        Self::start(
            inputs,
            cec_wallet::pndr_recovery_kit::ArchiveWorkerPin {
                path: env.archive_worker.path.clone(),
                sha256: env.archive_worker.sha256,
            },
            coordinator,
            label,
            deadline,
        )
    }
    fn stop(&mut self) -> bool {
        let Some(mut child) = self.child.take() else {
            return true;
        };
        if let Some(status) = child.try_wait().unwrap() {
            return status.success();
        }
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGTERM);
        }
        let polite = self
            .cleanup_deadline
            .min(Instant::now() + std::time::Duration::from_secs(10));
        while Instant::now() < polite {
            if let Some(status) = child.try_wait().unwrap() {
                return status.success();
            }
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let _ = child.wait();
        false
    }
    pub fn close(mut self) {
        assert!(self.stop(), "imported coordinator required forced cleanup");
    }
}
impl Drop for SavedCoordinator {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}
fn tail_cleanup_deadline() -> Instant {
    let limit: u64 = std::env::var("CEC_B04_CLEANUP_DEADLINE_NS")
        .unwrap()
        .parse()
        .unwrap();
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) },
        0
    );
    let now = now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64;
    assert!(limit > now);
    Instant::now() + std::time::Duration::from_nanos(limit - now)
}
fn coordinator_ready(socket: &Path, deadline: Instant) -> bool {
    match fs::symlink_metadata(socket) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return false,
        Err(error) => panic!("imported coordinator endpoint unavailable: {error}"),
        Ok(_) => (),
    }
    let mut stream = match cec_abci::pndr_transport::connect_owner_nonblocking(socket) {
        Ok(stream) => stream,
        Err(cec_abci::pndr_publication::Error::Unavailable) => return false,
        Err(error) => panic!("imported coordinator transport refused: {error:?}"),
    };
    let left = deadline
        .saturating_duration_since(Instant::now())
        .min(std::time::Duration::from_secs(5));
    assert!(!left.is_zero());
    stream.set_read_timeout(Some(left)).unwrap();
    stream.set_write_timeout(Some(left)).unwrap();
    // Existing W03 transport-only probe: unsupported operation 25 must return
    // exact DENIED with no body. It grants no financial/writer authority.
    let mut request = b"PNDR-NATIVE-COORD-v1\n".to_vec();
    request.push(25);
    request.extend(0u64.to_be_bytes());
    stream.write_all(&request).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut expected = b"PNDR-NATIVE-COORD-RESULT-v1\n".to_vec();
    expected.push(6);
    expected.extend(0u64.to_be_bytes());
    let mut response = vec![0; expected.len()];
    stream.read_exact(&mut response).unwrap();
    let mut extra = [0];
    assert!(response == expected && stream.read(&mut extra).unwrap() == 0);
    true
}
fn credential(slot: [u8; 16], password: &[u8]) -> Credential<'_> {
    Credential::Password { slot, password }
}
pub fn assert_source_denied(saved: &SavedRecovery) {
    for probe in [&saved.source_wallet_probe, &saved.original_validator_probe] {
        assert!(probe.is_absolute());
        let error = match fs::File::open(probe) {
            Ok(_) => panic!("original private source is visible to restored caller"),
            Err(error) => error,
        };
        assert!(matches!(
            error.kind(),
            std::io::ErrorKind::PermissionDenied | std::io::ErrorKind::NotFound
        ));
    }
    assert_ne!(saved.source_wallet_probe, saved.original_validator_probe);
}

/// Capture through normal protected native FullWallet export, retaining its
/// independent expectations while the original source is legitimately present.
/// The returned digest must be placed in the receiver's trusted input, outside
/// the package and outside the subsequently denied source namespace.
#[allow(clippy::too_many_arguments)]
pub fn export_full_wallet(
    wallet: &NativeWallet,
    session: &Session,
    source_slot: [u8; 16],
    source_password: &[u8],
    own_original: &CreateWallet,
    plan: PortablePlan,
    package: &Path,
    expectations: &Path,
    checker: &OfflineChecker,
    helpers: &cec_disclosure::account_view::PinnedHelpers,
    package_slot: [u8; 16],
    package_password: &[u8],
) -> [u8; 32] {
    let retained_plan = plan.clone();
    let action = wallet
        .prepare_composed_recovery(
            session,
            credential(source_slot, source_password),
            Some(own_original),
            plan,
            package,
            checker,
            helpers,
        )
        .unwrap();
    let intended = action.intended_capture().clone();
    let approval = action.recovery_preview().clone();
    wallet
        .export_composed_recovery(
            session,
            action,
            credential(source_slot, source_password),
            Some(own_original),
            checker,
            helpers,
            |_, deadline, check| {
                assert!(Instant::now() < deadline);
                check()?;
                Ok(vec![MethodMaterial::Password {
                    slot: package_slot,
                    password: Zeroizing::new(package_password.to_vec()),
                }])
            },
        )
        .unwrap();
    let bytes = read_private(package, 16 * 1024 * 1024);
    let ciphertext_digest = Sha256::digest(&bytes).into();
    let expectations_bytes = RestoreExpectations::new(
        retained_plan,
        intended,
        approval,
        ciphertext_digest,
        bytes.len() as u64,
    )
    .unwrap()
    .encode()
    .unwrap();
    publish_private(expectations, &expectations_bytes);
    Sha256::digest(&expectations_bytes).into()
}

/// Actual saved material -> inactive v3 custody -> authenticated Catalog
/// recovery -> selected original account -> provider FENCE and durable reopen.
/// The returned staged custody must remain alive through recovered wallet use.
#[allow(clippy::too_many_arguments)]
pub fn recover_saved(
    saved: &SavedRecovery,
    selection: &RecoverySelection,
    package_slot: [u8; 16],
    package_password: &[u8],
    destination_password: &[u8],
    companion_identity: &age::x25519::Identity,
    checker: &OfflineChecker,
    helpers: &cec_disclosure::account_view::PinnedHelpers,
    request: OwnerRestoreRequest,
    expected_account: &ExpectedKitAccount,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    coordinator: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin,
    label: &str,
    deadline: Instant,
) -> (StagedRestore, RecoveredMasterOwner, SavedCoordinator) {
    assert!(Instant::now() < deadline);
    let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
    assert_source_denied(saved);
    assert_eq!(
        request.destination,
        Path::new(cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT)
    );
    assert_eq!(
        request.coordinator,
        Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT).join("p/c.sock")
    );
    // The complete saved FullWallet owns the original kit/card factors.
    // Earlier path-bound native export copies are historical evidence only.
    let _companion = pinned_private(&saved.companion, 128 * 1024);
    let expected_bytes = pinned_private(&saved.expectations, 8 * 1024 * 1024);
    let expectations = RestoreExpectations::decode(&expected_bytes).unwrap();
    let staged = RestoreOpening::begin(
        &selection.destination_vault,
        selection.vault_id,
        selection.stage_operation,
    )
    .unwrap()
    .prepare_saved(
        &saved.package,
        expectations,
        MethodMaterial::Password {
            slot: package_slot,
            password: Zeroizing::new(package_password.to_vec()),
        },
        checker,
        helpers,
    )
    .unwrap()
    .confirm_password(selection.slot, destination_password)
    .unwrap();
    let (mut catalog, session) = NativeCatalog::begin_opening()
        .begin_staged_recovery(
            &staged,
            &saved.companion.path,
            companion_identity,
            selection.catalog_endpoints.clone(),
            credential(selection.slot, destination_password),
        )
        .unwrap();
    let action = catalog.preview_recovery(&session).unwrap();
    catalog
        .recover(
            &session,
            action,
            credential(selection.slot, destination_password),
            false,
        )
        .unwrap();
    let current = catalog.current_snapshot(&session).unwrap();
    drop(catalog);
    let current =
        required_provider_unavailable(&staged, selection, destination_password, &current, deadline);
    let (owner, imported_coordinator) = restore_selected_owner(
        &staged,
        selection,
        destination_password,
        checker,
        helpers,
        current,
        request,
        expected_account,
        genesis,
        coordinator,
        label,
        true,
        deadline,
    );
    (staged, owner, imported_coordinator)
}

/// Exact immutable effects at the diagnosed completed0022 boundary.
fn completed_effects(directory: &Path) -> std::collections::BTreeMap<String, [u8; 32]> {
    assert_eq!(
        read_private(&directory.join("restore-complete"), 64).as_slice(),
        b"CEC-S26-RESTORED-REOPENED\n"
    );
    assert!(
        !directory
            .join("reconstruction/restored/keyring/pndr-restore-incomplete")
            .exists()
    );
    for name in [
        "recovered-owner-selection.authority-lock",
        "writer-context.authority-lock",
        "shared-archive-opening.authority-lock",
        "recovered-owner-lock-selection",
        "recovered-owner-lock-selection.authority-lock",
        "recovered-owner-runtime.lock",
    ] {
        assert!(directory.join(name).is_file());
    }
    [
        "same-pair-fence",
        "writer-context",
        "shared-archive-opening",
        "recovered-owner-selection",
        "restore-complete",
    ]
    .into_iter()
    .map(|name| {
        let bytes = read_private(&directory.join(name), 2 * 1024 * 1024);
        assert!(!bytes.is_empty());
        (name.to_owned(), Sha256::digest(&bytes).into())
    })
    .collect()
}

/// Open the original selected stage and owner operation, preserving all effects.
#[allow(clippy::too_many_arguments)]
pub fn reopen_saved(
    saved: &SavedRecovery,
    selection: &RecoverySelection,
    destination_password: &[u8],
    checker: &OfflineChecker,
    helpers: &cec_disclosure::account_view::PinnedHelpers,
    request: OwnerRestoreRequest,
    expected_account: &ExpectedKitAccount,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    coordinator: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin,
    label: &str,
    restore_continuation: bool,
    pending_engine_continuation: bool,
    completed_owner_continuation: bool,
    deadline: Instant,
) -> (StagedRestore, RecoveredMasterOwner, SavedCoordinator) {
    assert!(Instant::now() < deadline);
    let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
    assert_source_denied(saved);
    let staged = RestoreOpening::begin(
        &selection.destination_vault,
        selection.vault_id,
        selection.stage_operation,
    )
    .unwrap()
    .open_password(selection.slot, destination_password, checker, helpers)
    .unwrap();
    let (catalog, session) = NativeCatalog::begin_opening()
        .open_staged_catalog(
            &staged,
            credential(selection.slot, destination_password),
            selection.catalog_endpoints.clone(),
        )
        .unwrap();
    let current = catalog.current_snapshot(&session).unwrap();
    let retained_effects =
        completed_owner_continuation.then(|| completed_effects(&request.destination));
    if restore_continuation {
        let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
        if pending_engine_continuation || completed_owner_continuation {
            let owner = &request.destination;
            assert!(owner.join("recovered-owner-pending").is_file());
            assert!(
                owner
                    .join("recovered-owner-pending.authority-lock")
                    .is_file()
            );
            if pending_engine_continuation {
                assert_eq!(
                    read_private(
                        &owner.join("reconstruction/restored/keyring/pndr-restore-incomplete"),
                        64
                    )
                    .as_slice(),
                    b"CEC-OWNER-RESTORE-INCOMPLETE\n"
                );
                for name in [
                    "recovered-owner-selection",
                    "writer-context",
                    "shared-archive-opening",
                    "same-pair-fence",
                ] {
                    for path in [
                        owner.join(name),
                        owner.join(name).with_extension("authority-stage"),
                        owner.join(name).with_extension("authority-lock"),
                    ] {
                        assert!(
                            !path.exists(),
                            "pending history boundary contains a later writer effect"
                        );
                    }
                }
            }
            let originals = root.join("imports/p/originals");
            let mut names: Vec<_> = fs::read_dir(&originals)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            names.sort();
            let mut expected: Vec<_> = [
                "change-discovery",
                "change-key-cipher",
                "enrollment",
                "history-trust",
                "kit-materialized",
                "original",
                "owner-bootstrap",
                "receive-discovery",
                "receive-key-cipher",
                "service-recovery",
                "software-backend",
            ]
            .map(std::ffi::OsString::from)
            .into_iter()
            .collect();
            expected.sort();
            assert_eq!(
                names, expected,
                "original inputs remain complete and unchanged in scope"
            );
            assert_eq!(
                read_private(&originals.join("kit-materialized"), 64).as_slice(),
                b"CEC-S26-ORIGINAL-INPUTS-ONLY\n"
            );
            assert!(root.join("native/imported-services-p.plan").is_file());
        } else {
            assert!(!request.destination.exists() && !root.join("imports/p/originals").exists());
            assert!(!root.join("native/imported-services-p.plan").exists());
        }
        let controls: serde_json::Value = serde_json::from_slice(&read_private(
            &root.join("native/recovery-refusal-controls.json"),
            4096,
        ))
        .unwrap();
        assert_eq!(
            controls,
            serde_json::json!({"missing_package_refused":true,
            "corrupt_ciphertext_eof_refused":true,"altered_owner_refused":true,
            "altered_context_refused":true,"no_owner_restore_or_fence_effect":true})
        );
        assert_eq!(
            current.decision().change().unwrap().kind,
            cec_core::pndr_catalog_authority::RECOVER
        );
        let progress = staged.progress().unwrap();
        assert!(progress.captured_metadata_readable && progress.activation_pending);
        let expectation_bytes = pinned_private(&saved.expectations, 8 * 1024 * 1024);
        RestoreExpectations::decode(&expectation_bytes).unwrap();
        let package = read_private(
            &saved.package,
            cec_wallet::wallet_recovery_package::MAX_CIPHERTEXT,
        );
        let expectation: serde_json::Value = serde_json::from_slice(&expectation_bytes).unwrap();
        assert_eq!(
            expectation["ciphertext_digest"],
            serde_json::json!(<[u8; 32]>::from(Sha256::digest(&package)))
        );
        assert_eq!(
            expectation["ciphertext_len"],
            serde_json::json!(package.len())
        );
        if pending_engine_continuation || completed_owner_continuation {
            let prior_invocation = if completed_owner_continuation {
                "0022"
            } else {
                "0021"
            };
            let prior: serde_json::Value = serde_json::from_slice(&read_private(
                &root.join(format!(
                    "native/recovery-stage-readback-restore-continue-{prior_invocation}.json"
                )),
                65536,
            ))
            .unwrap();
            assert_eq!(prior["schema"], "cec-dpos-b04-staged-continuation-v1");
            if completed_owner_continuation {
                assert_eq!(prior["pending_engine_continuation"], true);
            }
            assert_eq!(prior["vault_id"], serde_json::json!(selection.vault_id));
            assert_eq!(
                prior["stage_operation"],
                serde_json::json!(selection.stage_operation)
            );
            assert_eq!(
                prior["owner_operation"],
                serde_json::json!(selection.owner_operation)
            );
            assert_eq!(
                prior["expectations_sha256"],
                serde_json::json!(saved.expectations.sha256)
            );
            assert_eq!(
                prior["package_sha256"],
                serde_json::json!(<[u8; 32]>::from(Sha256::digest(&package)))
            );
            assert_eq!(
                prior["catalog_head"],
                serde_json::json!(current.decision().head())
            );
            assert_eq!(
                prior["catalog_epoch"],
                serde_json::json!(current.decision().epoch())
            );
            assert_eq!(
                prior["catalog_floor"],
                serde_json::json!(current.decision().floor().index)
            );
            assert_eq!(
                prior["catalog_writer"],
                serde_json::json!(current.decision().writer())
            );
            assert_eq!(prior["retained_controls"], controls);
        }
        publish_private(&root.join(format!("native/recovery-stage-readback-{label}.json")),
            &serde_json::to_vec(&serde_json::json!({"schema":"cec-dpos-b04-staged-continuation-v1",
                "vault_id":selection.vault_id,"stage_operation":selection.stage_operation,
                "owner_operation":selection.owner_operation,"expectations_sha256":saved.expectations.sha256,
                "package_sha256":<[u8;32]>::from(Sha256::digest(&package)),
                "catalog_head":current.decision().head(),"catalog_epoch":current.decision().epoch(),
                "catalog_floor":current.decision().floor().index,"catalog_writer":current.decision().writer(),
                "stage_progress":progress,"retained_controls":controls,"pending_engine_continuation":pending_engine_continuation,
                "completed_owner_continuation":completed_owner_continuation,"completed_effects_sha256":retained_effects.as_ref(),
                "scope":"authenticated same staged custody and Catalog; owning pending or completed branch retains all original effects"})).unwrap());
    }
    drop(catalog);
    let current = if restore_continuation {
        required_provider_unavailable(&staged, selection, destination_password, &current, deadline)
    } else {
        current
    };
    let (owner, imported_coordinator) = restore_selected_owner(
        &staged,
        selection,
        destination_password,
        checker,
        helpers,
        current,
        request,
        expected_account,
        genesis,
        coordinator,
        label,
        false,
        deadline,
    );
    if let Some(before) = retained_effects {
        assert_eq!(
            before,
            completed_effects(owner.recovery_report().unwrap().destination.as_path()),
            "completed owner reopen must preserve its original effects"
        );
        let report = owner.recovery_report().unwrap();
        publish_private(&Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT).join(format!("native/recovery-completed-effects-{label}.json")),
            &serde_json::to_vec(&serde_json::json!({"schema":"cec-dpos-b04-completed-reopen-v1",
                "owner_operation":selection.owner_operation,"effects_before_and_after_sha256":before,
                "verified_height":report.verified_height,"writer_generation":report.writer_generation,
                "disk_reopened":report.disk_reopened,"scope":"same completed owner handle reopened; no second FENCE or publication; Start tail not yet established"})).unwrap());
    }
    (staged, owner, imported_coordinator)
}

#[allow(clippy::too_many_arguments)]
fn restore_selected_owner(
    staged: &StagedRestore,
    selection: &RecoverySelection,
    destination_password: &[u8],
    checker: &OfflineChecker,
    helpers: &cec_disclosure::account_view::PinnedHelpers,
    current: cec_core::pndr_catalog_authority::Current,
    request: OwnerRestoreRequest,
    expected: &ExpectedKitAccount,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    coordinator: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin,
    label: &str,
    refusal_controls: bool,
    deadline: Instant,
) -> (RecoveredMasterOwner, SavedCoordinator) {
    let destination = request.destination.clone();
    let archive = cec_wallet::pndr_recovery_kit::ArchiveWorkerPin {
        path: request.kit.worker.path.clone(),
        sha256: request.kit.worker.sha256,
    };
    let mut admission = NativeCatalog::begin_opening()
        .preview_staged_owner_restore(
            staged,
            credential(selection.slot, destination_password),
            selection.account,
            checker,
            helpers,
            current,
            selection.catalog_endpoints.clone(),
            selection.owner_operation,
            request,
        )
        .unwrap();
    if refusal_controls {
        assert!(!destination.exists());
        let imports =
            Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT).join("imports/p/originals");
        assert!(!imports.exists());
        let mut crossed = *expected;
        crossed.owner[0] ^= 1;
        assert!(
            admission
                .materialize_original_services(
                    credential(selection.slot, destination_password),
                    genesis,
                    &crossed,
                )
                .is_err()
        );
        let mut crossed = *expected;
        crossed.config[0] ^= 1;
        assert!(
            admission
                .materialize_original_services(
                    credential(selection.slot, destination_password),
                    genesis,
                    &crossed,
                )
                .is_err()
        );
        assert!(!imports.exists() && !destination.exists());
        publish_private(
            &Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT)
                .join("native/recovery-refusal-controls.json"),
            &serde_json::to_vec(&serde_json::json!({"missing_package_refused":true,
                "corrupt_ciphertext_eof_refused":true,"altered_owner_refused":true,
                "altered_context_refused":true,"no_owner_restore_or_fence_effect":true}))
            .unwrap(),
        );
    }
    let inputs = admission
        .materialize_original_services(
            credential(selection.slot, destination_password),
            genesis,
            expected,
        )
        .unwrap();
    let imported_coordinator =
        SavedCoordinator::start(inputs, archive, coordinator, label, deadline);
    let owner = admission
        .restore(credential(selection.slot, destination_password))
        .unwrap();
    assert!(owner.recovery_report().unwrap().disk_reopened);
    assert!(owner.recovery_report().unwrap().writer_generation > 0);
    (owner, imported_coordinator)
}

/// Ready/mature positive tail uses the library's production SystemClock and
/// independently selected recent native pin. It starts no scripted clock.
#[allow(clippy::too_many_arguments)]
pub fn start_recovered(
    owner: RecoveredMasterOwner,
    slot: [u8; 16],
    password: &[u8],
    config: OwnerRuntimeConfig,
    genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
    trust: &NativeTrustInput,
    live_history_target: u64,
    deadline: Instant,
) -> RecoveredMasterWallet {
    assert!(Instant::now() < deadline);
    let mut config = owner.configure_runtime(config).unwrap();
    let mut wallet = owner.open(credential(slot, password)).unwrap();
    wallet
        .provision_chain_trust(genesis.clone(), trust, deadline)
        .unwrap();
    let verified = serde_json::to_value(wallet.current_chain_observation().unwrap()).unwrap();
    assert_eq!(
        verified["state_height"],
        serde_json::json!(live_history_target)
    );
    config.history_target = Some(live_history_target);
    let action = wallet
        .recovered_start_preview(&config, genesis.clone(), false, deadline)
        .unwrap();
    let policy = wallet.recovered_start_policy(&action).unwrap();
    assert!(policy.local_pause_was_not_restored && !policy.pause_first);
    let authorization = wallet
        .approve_recovered_start(credential(slot, password), &action)
        .unwrap();
    wallet
        .start_recovered(action, &authorization, config, genesis, deadline)
        .unwrap();
    wallet
}

fn typed_command_data(value: &serde_json::Value) -> cec_wallet::runtime_ipc::TypedRuntimeCommand {
    // The owning tagged parser requires original JSON bytes for borrowed RawValue.
    serde_json::from_slice(&serde_json::to_vec(value).unwrap()).unwrap()
}

#[test]
fn b04_typed_command_data_roundtrip() {
    use cec_wallet::{pndr_api as api, runtime_ipc::TypedRuntimeCommand as T};
    let payment = api::PaymentLeg {
        root_hex: "11".repeat(32),
        asset_hex: "22".repeat(32),
        amount: 9,
    };
    let quote = api::Quote {
        admission: None,
        quote_id: "33".repeat(32),
        legs: vec![api::QuoteLeg {
            payment: payment.clone(),
            bundle_id_hex: "44".repeat(32),
            policy_commitment_hex: "55".repeat(32),
            bundle_generation: 1,
        }],
        reviewed_changes: None,
        sender_bundle_id_hex: "66".repeat(32),
        sender_policy_commitment_hex: "77".repeat(32),
        sender_bundle_generation: 1,
        network_hex: "88".repeat(32),
        config_hex: "99".repeat(32),
        profile_hex: "aa".repeat(32),
        genesis_hex: "bb".repeat(32),
        fee: 7,
        memo: "B04 parser check".into(),
        request_id: None,
        valid_until: 300,
        service_allowance: api::ServiceAllowance::Covered,
    };
    for command in [
        T::Staking {
            operation: cec_wallet::dpos_owner::Command::Confirm {
                plan: "ea78865b8ccfaa1401eb5b5fba767f4f11a65b853b971a53f585561e28c003cc".into(),
            },
        },
        T::ContactPayment {
            operation: api::Command::Quote {
                legs: vec![payment],
                memo: "B04 parser check".into(),
                request_id: None,
                fee: 7,
            },
        },
        T::ContactPayment {
            operation: api::Command::Confirm {
                command_id: "cc".repeat(16),
                quote,
            },
        },
    ] {
        let encoded = serde_json::to_value(command).unwrap();
        let decoded = typed_command_data(&encoded);
        assert_eq!(serde_json::to_value(decoded).unwrap(), encoded);
    }
    assert!(
        serde_json::from_slice::<T>(
            br#"{"command":"staking","command":"status","operation":{"op":"confirm","plan":"00"}}"#
        )
        .is_err()
    );
}

fn tail_id(value: &serde_json::Value) -> [u8; 32] {
    serde_json::from_value(value.clone()).unwrap()
}
fn tail_pin(value: &serde_json::Value) -> RetainedPin {
    serde_json::from_value(value.clone()).unwrap()
}
fn tail_worker(value: &serde_json::Value) -> cec_wallet::pndr_recovery_kit::ArchiveWorkerPin {
    let pin = tail_pin(value);
    cec_wallet::pndr_recovery_kit::ArchiveWorkerPin {
        path: pin.path,
        sha256: pin.sha256,
    }
}
fn tail_deadline() -> Instant {
    let limit: u64 = std::env::var("CEC_B04_ACTION_DEADLINE_NS")
        .unwrap()
        .parse()
        .unwrap();
    let mut now = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut now) },
        0
    );
    let now = now.tv_sec as u64 * 1_000_000_000 + now.tv_nsec as u64;
    assert!(limit > now && limit - now <= 1_020_000_000_000);
    Instant::now() + std::time::Duration::from_nanos(limit - now)
}
fn confirmation_payload(value: &serde_json::Value, plan: &str) -> bool {
    let hash = |v: &serde_json::Value| {
        v.as_str().is_some_and(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        })
    };
    let base = [
        "plan",
        "transaction",
        "height",
        "action",
        "outputs",
        "payout_atoms",
        "payout_nullifier",
        "reserve_result",
    ];
    let lookup = value.get("schema").is_some();
    let Some(fields) = value.as_object() else {
        return false;
    };
    if fields.len() != base.len() + if lookup { 3 } else { 0 }
        || !base.iter().all(|key| fields.contains_key(*key))
        || value["plan"].as_str() != Some(plan)
        || !hash(&value["plan"])
        || !hash(&value["transaction"])
        || !value["height"].as_u64().is_some_and(|h| h > 0)
        || !value["action"]
            .as_u64()
            .is_some_and(|a| (1..=20).contains(&a))
        || !value["outputs"]
            .as_u64()
            .is_some_and(|n| u16::try_from(n).is_ok())
        || value["payout_atoms"].as_u64().is_none()
        || !(value["payout_nullifier"].is_null() || hash(&value["payout_nullifier"]))
        || !(value["reserve_result"].is_null() || value["reserve_result"].is_object())
    {
        return false;
    }
    !lookup
        || (value["schema"] == "cec-dpos-confirmation-observation-v1"
            && value["freshness"] == "current"
            && value["completed"] == true)
}

#[test]
fn b04_confirmation_completion_shapes() {
    use cec_wallet::runtime_ipc::{ResponseStatus, RuntimeResponse};
    use serde_json::json;
    let plan = "ea78865b8ccfaa1401eb5b5fba767f4f11a65b853b971a53f585561e28c003cc";
    let body = json!({"plan":plan,"transaction":"b0ad89639cb74f90adb14724884da6ee50e9f4f861bb65f8b7ea601dc776d34b",
        "height":41,"action":cec_nam::dpos::Action::Settle as u8,"outputs":1,"payout_atoms":0,
        "payout_nullifier":null,"reserve_result":null});
    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
    let want = json!({"kind":"staking_confirmation","plan":plan});
    response.staking = Some(body.clone());
    assert!(tail_complete(&want, &response));
    let mut lookup = body.clone();
    lookup["schema"] = json!("cec-dpos-confirmation-observation-v1");
    lookup["freshness"] = json!("current");
    lookup["completed"] = json!(true);
    response.staking = Some(lookup.clone());
    assert!(tail_complete(&want, &response));
    lookup["completed"] = json!(false);
    response.staking = Some(lookup);
    assert!(!tail_complete(&want, &response));
    let mut wrong = body.clone();
    wrong["plan"] = json!("11".repeat(32));
    response.staking = Some(wrong);
    assert!(!tail_complete(&want, &response));
    let mut partial = body;
    partial.as_object_mut().unwrap().remove("transaction");
    response.staking = Some(partial);
    assert!(!tail_complete(&want, &response));
    response.staking = Some(json!({"schema":"cec-dpos-owner-status-v1","height":41,"plans":[]}));
    assert!(!tail_complete(&want, &response));
    response.staking = Some(json!({"plan":plan,"confirmed":[41,0]}));
    assert!(!tail_complete(&want, &response));
}

fn tail_complete(
    want: &serde_json::Value,
    response: &cec_wallet::runtime_ipc::RuntimeResponse,
) -> bool {
    if response.status != cec_wallet::runtime_ipc::ResponseStatus::Observed {
        return false;
    }
    let data = response.staking.as_ref();
    match want["kind"].as_str().unwrap() {
        "observed" => true,
        "staking_preparation" => data.is_some_and(|v| {
            v["retained"] == true && v["audited"] == true && v["plan"].is_string()
        }),
        "staking_proof" => data.is_some_and(|v| {
            v["plan"] == want["plan"]
                && v["transaction"].is_string()
                && v["candidate_sha256"].is_string()
        }),
        "staking_submission" => data.is_some_and(|v| {
            if v["plan"] != want["plan"] || !v["submission_reply"].is_object() {
                return false;
            }
            let path = Path::new(
                want["receipt_path"]
                    .as_str()
                    .expect("exact original payout durable receipt"),
            );
            assert_eq!(
                path.parent(),
                Some(
                    Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT)
                        .join("native")
                        .as_path()
                )
            );
            if !path.exists() {
                return false;
            }
            let Ok(receipt) = serde_json::from_slice::<serde_json::Value>(&read_private(
                path,
                2 * cec_nam::operation::MAX_CANDIDATE + 131072,
            )) else {
                return false;
            };
            let Some(encoded) = receipt["receipt_b64"].as_str() else {
                return false;
            };
            let Ok(certificate) =
                cec_api::decode(encoded, cec_nam::operation::MAX_CANDIDATE + 65536)
            else {
                return false;
            };
            if certificate.is_empty() {
                return false;
            }
            receipt["tx_id_hex"] == v["transaction"]
                && v["submission_reply"]["plan"] == v["plan"]
                && v["submission_reply"]["transaction"] == v["transaction"]
                && v["candidate_sha256"].as_str().is_some_and(|hash| {
                    hash.len() == 64
                        && hash
                            .bytes()
                            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
                })
                && v["submission_reply"]["candidate_sha256"] == v["candidate_sha256"]
        }),
        "staking_confirmation" => data.is_some_and(|v| {
            want["plan"]
                .as_str()
                .is_some_and(|plan| confirmation_payload(v, plan))
        }),
        "contact_submitted" => {
            let receipt_path = Path::new(
                want["receipt_path"]
                    .as_str()
                    .expect("exact original durable receipt path"),
            );
            assert!(
                receipt_path.starts_with(
                    Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT).join("native")
                )
            );
            assert!(!receipt_path.components().any(|component| matches!(
                component,
                std::path::Component::ParentDir | std::path::Component::CurDir
            )));
            if !receipt_path.exists() {
                return false;
            }
            // A protected/transaction projection precedes network submission.
            // Keep this actor alive until the selected proxy observes the same
            // original's durable Node receipt. The parent still authenticates
            // its certificate and signed inclusion separately.
            let bytes = read_private(receipt_path, 2 * cec_nam::operation::MAX_CANDIDATE + 131072);
            let Ok(receipt) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
                // The create-new collector may still be writing this inode.
                // A partial observation grants no completion or redelivery.
                return false;
            };
            matches!(response.contact_payment.as_ref(),Some(cec_wallet::pndr_api::Response::Operation {operation})
            if operation.transaction_id_hex.is_some()
                && operation.initial_protection==cec_wallet::pndr_api::InitialProtection::Established
                && receipt["tx_id_hex"].as_str()==operation.transaction_id_hex.as_deref())
        }
        "contact_final" => {
            matches!(response.contact_payment.as_ref(),Some(cec_wallet::pndr_api::Response::Operation {operation})
            if operation.financial==cec_wallet::pndr_api::FinancialState::VerifiedFinal)
        }
        "contact_payment" => response.contact_payment.as_ref().is_some_and(|response| {
            serde_json::to_value(response).unwrap()["result"] == want["result"]
        }),
        "contact_operation" => {
            matches!(response.contact_payment.as_ref(),Some(cec_wallet::pndr_api::Response::Operation {operation})
            if operation.command_id.as_deref()==want["command_id"].as_str()
                && if want["final"].as_bool().unwrap_or(false) {
                    operation.financial==cec_wallet::pndr_api::FinancialState::VerifiedFinal
                } else {operation.transaction_id_hex.is_some()
                    && operation.initial_protection==cec_wallet::pndr_api::InitialProtection::Established})
        }
        _ => panic!("exact recovery completion selector required"),
    }
}

// Caller dispatch only. The managed RuntimeClient independently enforces the
// production classification/session boundary; this list grants no authority.
pub(super) fn selected_read(command: &cec_wallet::runtime_ipc::TypedRuntimeCommand) -> bool {
    use cec_wallet::{
        dpos_owner::Command as S, pndr_api::Command as P, runtime_ipc::TypedRuntimeCommand as T,
    };
    matches!(
        command,
        T::Status
            | T::ReceivedSpendability { .. }
            | T::CommandStatus { .. }
            | T::Staking {
                operation: S::Status
                    | S::LookupDeposit { .. }
                    | S::LookupAdopt { .. }
                    | S::LookupPlan { .. }
                    | S::LookupPreparation { .. }
                    | S::LookupConfirmation { .. }
            }
            | T::ContactPayment {
                operation: P::Contact { .. }
                    | P::Estimate { .. }
                    | P::EstimateContribution { .. }
                    | P::Quote { .. }
                    | P::Query { .. }
                    | P::Activity { .. }
                    | P::FeeEvidence { .. }
                    | P::InspectRequest { .. }
            }
            | T::DisclosurePreview { .. }
    )
}

// These selected commands have no financial command ID. In particular, an
// UNKNOWN VerifyContact is not queryable through query_original. Observe the
// owning current record without repeating its explicit trust effect.
fn selected_observation_command(
    command: &cec_wallet::runtime_ipc::TypedRuntimeCommand,
) -> Option<cec_wallet::runtime_ipc::TypedRuntimeCommand> {
    use cec_wallet::{pndr_api::Command as P, runtime_ipc::TypedRuntimeCommand as T};
    match command {
        T::ContactPayment {
            operation: P::VerifyContact { root_hex, .. },
        } => Some(T::ContactPayment {
            operation: P::Contact {
                root_hex: root_hex.clone(),
            },
        }),
        T::ContactPayment {
            operation: P::Discover { .. },
        } => Some(T::ContactPayment {
            operation: P::Activity {
                after: None,
                limit: cec_wallet::pndr_api::MAX_ACTIVITY,
            },
        }),
        T::Sync => Some(T::Status),
        T::Status
        | T::ReceivedSpendability { .. }
        | T::DisclosurePreview { .. }
        | T::ContactPayment {
            operation: P::Contact { .. } | P::Activity { .. },
        } => Some(command.clone()),
        // A Quote is deliberately excluded: another live read renews its terms.
        _ => None,
    }
}

pub(super) fn has_selected_observation(
    command: &cec_wallet::runtime_ipc::TypedRuntimeCommand,
) -> bool {
    selected_observation_command(command).is_some()
}

fn exact_contact_observation(
    original: &cec_wallet::pndr_api::Command,
    response: &cec_wallet::pndr_api::Response,
) -> bool {
    use cec_crypto::pndr_contacts::{BUNDLE_BODY_LEN, ContactPublicKey};
    use cec_wallet::pndr_api::{Command, Response};
    let Command::VerifyContact {
        root_hex,
        label,
        history_b64,
    } = original
    else {
        return false;
    };
    let Response::Contact { contact } = response else {
        return false;
    };
    if !original.valid() || !response.valid() || history_b64.len() != 1 {
        return false;
    }
    let Ok(bundle) = cec_api::decode(&history_b64[0], BUNDLE_BODY_LEN + 64) else {
        return false;
    };
    if bundle.len() != BUNDLE_BODY_LEN + 64 || &bundle[..11] != b"PNDRS08B\x02\x00\x01" {
        return false;
    }
    let Ok(root) = cec_api::id(root_hex) else {
        return false;
    };
    let Ok(key) = ContactPublicKey::parse(root) else {
        return false;
    };
    if bundle[11..43] != root
        || key
            .verify_bundle(
                &bundle[..BUNDLE_BODY_LEN],
                bundle[BUNDLE_BODY_LEN..].try_into().unwrap(),
            )
            .is_err()
    {
        return false;
    }
    // Same immutable body-ID grammar as the owning policy verifier. Contact
    // itself reauthenticates the selected policy, context, history and time.
    let mut digest = Sha256::new();
    digest.update(b"CEC-PNDR-S08-BUNDLE-ID\x02");
    digest.update((BUNDLE_BODY_LEN as u32).to_be_bytes());
    digest.update(&bundle[..BUNDLE_BODY_LEN]);
    let generation = u64::from_be_bytes(bundle[171..179].try_into().unwrap());
    let until = u64::from_be_bytes(bundle[219..227].try_into().unwrap());
    contact.root_hex == *root_hex
        && contact.label == *label
        && generation == 1
        && bundle[179..211] == [0; 32]
        && contact.bundle_generation == generation
        && contact.valid_until == until
        && contact.bundle_id_hex == hex::encode(digest.finalize())
        && contact.policy_commitment_hex
            == hex::encode(&bundle[BUNDLE_BODY_LEN - 65..BUNDLE_BODY_LEN - 33])
}

fn selected_observation_complete(
    original: &cec_wallet::runtime_ipc::TypedRuntimeCommand,
    want: &serde_json::Value,
    target: u64,
    response: &cec_wallet::runtime_ipc::RuntimeResponse,
) -> bool {
    use cec_wallet::{
        pndr_api as api,
        runtime_ipc::{ResponseStatus, TypedRuntimeCommand as T},
    };
    if response.status != ResponseStatus::Observed || response.error_code.is_some() {
        return false;
    }
    match original {
        T::ContactPayment {
            operation: command @ api::Command::VerifyContact { .. },
        } => response
            .contact_payment
            .as_ref()
            .is_some_and(|r| exact_contact_observation(command, r)),
        T::ContactPayment {
            operation: api::Command::Discover { limit },
        } => {
            assert_eq!(want["kind"], "discovery_payment");
            assert_eq!(want["limit"].as_u64(), Some(u64::from(*limit)));
            matches!(response.contact_payment.as_ref(),Some(api::Response::Activity {items,..}) if items.iter().any(|item|
                item.valid() && item.direction==api::ActivityDirection::Incoming
                && item.command_id.is_none() && item.fee.is_none() && item.request_id.is_none()
                && item.supply.is_none() && item.contribution.is_none() && !item.reserve_only
                && item.transaction_id_hex.as_deref()==want["transaction"].as_str()
                && item.verified_height==target && item.legs.len()==1
                && item.legs[0].root_hex==want["root"]
                && item.legs[0].asset_hex==hex::encode(cec_nam::note::NATIVE)
                && Some(item.legs[0].amount)==want["amount"].as_u64()
                && item.delivery==api::DeliveryState::Retrieved
                && item.protection==api::ProtectionState::NotEstablished
                && item.initial_protection==api::InitialProtection::NotEstablished))
        }
        T::Sync | T::Status => response.payload.as_ref().is_some_and(|p| {
            p.valid()
                && !p.seed_only_guard
                && !p.contradiction_guard
                && p.verified_height == target
                && p.private_scan_height == target
                && p.requested_target_height == Some(target)
                && p.pending_commands == 0
        }),
        T::ReceivedSpendability { .. } => {
            response.received_spendability.as_ref().is_some_and(|p| {
                p.spendable() && p.verified_height == target && p.private_scan_height == target
            })
        }
        T::DisclosurePreview { selector } => response
            .disclosure_preview
            .as_ref()
            .is_some_and(|p| p.valid() && p.matches_selector(selector)),
        T::ContactPayment { operation } => response
            .contact_payment
            .as_ref()
            .is_some_and(|r| r.valid_for(operation)),
        _ => false,
    }
}

#[test]
fn b04_selected_observation_data() {
    use cec_crypto::pndr_contacts::{BUNDLE_BODY_LEN, ContactIssuer};
    use cec_wallet::{
        pndr_api as api,
        runtime_ipc::{ResponseStatus, RuntimeResponse, TypedRuntimeCommand as T},
    };
    use serde_json::json;
    // Collector comparison only: actual policy/context validity remains owned
    // by the normal Contact read, never by this test's public body fixture.
    let issuer = ContactIssuer::generate().unwrap();
    let root = issuer.public_key().contact_exchange_bytes();
    let mut body = vec![0; BUNDLE_BODY_LEN];
    body[..11].copy_from_slice(b"PNDRS08B\x02\x00\x01");
    body[11..43].copy_from_slice(&root);
    body[171..179].copy_from_slice(&1u64.to_be_bytes());
    body[219..227].copy_from_slice(&1000u64.to_be_bytes());
    body[BUNDLE_BODY_LEN - 65..BUNDLE_BODY_LEN - 33].fill(7);
    let mut digest = Sha256::new();
    digest.update(b"CEC-PNDR-S08-BUNDLE-ID\x02");
    digest.update((BUNDLE_BODY_LEN as u32).to_be_bytes());
    digest.update(&body);
    let bundle_id = hex::encode(digest.finalize());
    let signature = issuer.sign_bundle(&body).unwrap();
    body.extend_from_slice(&signature);
    let original = api::Command::VerifyContact {
        root_hex: hex::encode(root),
        label: "retained original".into(),
        history_b64: vec![cec_api::encode(&body)],
    };
    let contact = api::ContactView {
        root_hex: hex::encode(root),
        label: "retained original".into(),
        bundle_id_hex: bundle_id,
        policy_commitment_hex: hex::encode([7; 32]),
        bundle_generation: 1,
        valid_until: 1000,
    };
    let observed = api::Response::Contact {
        contact: contact.clone(),
    };
    assert!(exact_contact_observation(&original, &observed));
    assert!(!exact_contact_observation(
        &original,
        &api::Response::ContactAbsent {
            root_hex: hex::encode(root)
        }
    ));
    for field in [
        "root_hex",
        "label",
        "bundle_id_hex",
        "policy_commitment_hex",
        "bundle_generation",
        "valid_until",
    ] {
        let mut wrong = serde_json::to_value(&contact).unwrap();
        wrong[field] = match field {
            "bundle_generation" | "valid_until" => json!(2),
            "label" => json!("other"),
            _ => json!("ab".repeat(32)),
        };
        assert!(!exact_contact_observation(
            &original,
            &api::Response::Contact {
                contact: serde_json::from_value(wrong).unwrap()
            }
        ));
    }
    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
    response.payload = Some(cec_wallet::runtime_ipc::StatusPayload {
        generation: 1,
        verified_height: 45,
        private_scan_height: 45,
        pending_commands: 0,
        paused: false,
        sync_phase: cec_wallet::runtime_ipc::SyncPhase::Cached,
        seed_only_guard: false,
        contradiction_guard: false,
        requested_target_height: Some(45),
        untrusted_target_height: None,
    });
    assert!(selected_observation_complete(
        &T::Sync,
        &json!({"kind":"observed"}),
        45,
        &response
    ));
    assert!(!selected_observation_complete(
        &T::Sync,
        &json!({"kind":"observed"}),
        44,
        &response
    ));
    response.payload.as_mut().unwrap().contradiction_guard = true;
    assert!(!selected_observation_complete(
        &T::Sync,
        &json!({"kind":"observed"}),
        45,
        &response
    ));
    let item = api::ActivityItem {
        original_request_sha256_hex: None,
        activity_id: format!("incoming:{}", "12".repeat(32)),
        direction: api::ActivityDirection::Incoming,
        command_id: None,
        sender_identity: api::SenderIdentity::Unverified,
        transaction_id_hex: Some("34".repeat(32)),
        legs: vec![api::PaymentLeg {
            root_hex: hex::encode(root),
            asset_hex: hex::encode(cec_nam::note::NATIVE),
            amount: 17,
        }],
        supply: None,
        contribution: None,
        reserve_only: false,
        fee: None,
        request_id: None,
        financial: api::FinancialState::Available,
        delivery: api::DeliveryState::Retrieved,
        protection: api::ProtectionState::NotEstablished,
        initial_protection: api::InitialProtection::NotEstablished,
        display: api::DisplayState::Available,
        freshness: api::Freshness::Current,
        verified_height: 45,
    };
    let command = T::ContactPayment {
        operation: api::Command::Discover { limit: 32 },
    };
    let want = json!({"kind":"discovery_payment","transaction":"34".repeat(32),"root":hex::encode(root),"amount":17,"limit":32});
    response.payload = None;
    response.contact_payment = Some(api::Response::Activity {
        items: vec![item],
        next_after: None,
    });
    assert!(selected_observation_complete(
        &command, &want, 45, &response
    ));
    for field in ["transaction", "root", "amount"] {
        let mut wrong = want.clone();
        wrong[field] = if field == "amount" {
            json!(18)
        } else {
            json!("56".repeat(32))
        };
        assert!(!selected_observation_complete(
            &command, &wrong, 45, &response
        ));
    }
    assert!(!selected_observation_complete(
        &command, &want, 44, &response
    ));
    response.contact_payment = Some(api::Response::Activity {
        items: vec![],
        next_after: None,
    });
    assert!(!selected_observation_complete(
        &command, &want, 45, &response
    ));
}

/// Separate normal managed read IDs are explicit DATA, never replacement
/// financial/verification attempts. The original effect receipt stays intact.
pub(super) fn observe_selected_original(
    client: &cec_wallet::runtime_client::RuntimeClient,
    original: &cec_wallet::runtime_client::RetainedCommand,
    state: &Path,
    capture: &str,
    want: &serde_json::Value,
    target: u64,
    initial: Option<&cec_wallet::runtime_ipc::RuntimeResponse>,
    deadline: Instant,
) -> Option<cec_wallet::runtime_client::OperatorResult> {
    use cec_wallet::{runtime_client::OperatorResult, runtime_ipc::ResponseStatus};
    let command = selected_observation_command(original.command())?;
    assert!(selected_read(&command));
    let before = read_private(&client.receipt_file(original).unwrap(), 256 * 1024);
    if let Some(response) = initial {
        let mut result = OperatorResult::before_delivery(client, original).unwrap();
        result.response = response.clone();
        client
            .reserve_output(
                &state.join(format!("saved/{capture}-direct-response.cec")),
                &result,
            )
            .unwrap()
            .finish(&result)
            .unwrap();
        assert!(response.status != ResponseStatus::Refused);
        if selected_observation_complete(original.command(), want, target, response) {
            return Some(result);
        }
        if matches!(
            original.command(),
            cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                operation: cec_wallet::pndr_api::Command::VerifyContact { .. }
            }
        ) && response.status == ResponseStatus::Observed
        {
            panic!(
                "direct contact reply conflicts with exact retained history/label; preserve original"
            );
        }
    }
    let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
    for index in 0usize.. {
        assert!(
            Instant::now() < deadline,
            "original effect unresolved; observe only, never redeliver"
        );
        let evidence = root.join(format!("native/b04-read-{capture}-{index}.json"));
        if evidence.exists() {
            continue;
        }
        let read = client.retain(command.clone()).unwrap();
        let mut result = OperatorResult::before_delivery(client, &read).unwrap();
        publish_private(&evidence,&serde_json::to_vec(&serde_json::json!({
            "schema":"cec-dpos-b04-owning-read-v1",
            "original_request_id":original.local_request_id(),
            "original_request_sha256":original.request_sha256_hex(),
            "original_receipt_sha256":hex::encode(Sha256::digest(&before)),
            "read_request_id":read.local_request_id(),"read_request_sha256":read.request_sha256_hex(),
            "read_command":read.command(),"completion":want,"pinned_target":target,
            "meaning":"current owning observation; original effect reply remains retained"
        })).unwrap());
        client
            .reserve_output(
                &state.join(format!("saved/{capture}-read-{index}-intent.cec")),
                &result,
            )
            .unwrap()
            .finish(&result)
            .unwrap();
        result.response = client.deliver_once(&read).unwrap();
        client
            .reserve_output(
                &state.join(format!("saved/{capture}-read-{index}-response.cec")),
                &result,
            )
            .unwrap()
            .finish(&result)
            .unwrap();
        publish_private(
            &root.join(format!("native/b04-read-{capture}-{index}-response.json")),
            &serde_json::to_vec(&result).unwrap(),
        );
        assert_eq!(
            read_private(&client.receipt_file(original).unwrap(), 256 * 1024),
            before
        );
        assert!(
            result.response.status != ResponseStatus::Refused,
            "owning read refused; original preserved"
        );
        if selected_observation_complete(original.command(), want, target, &result.response) {
            return Some(result);
        }
        // ContactAbsent or a conflicting authenticated contact cannot be repaired
        // by another VerifyContact. A later read must not hide that refusal.
        if matches!(
            original.command(),
            cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                operation: cec_wallet::pndr_api::Command::VerifyContact { .. }
            }
        ) && result.response.status == ResponseStatus::Observed
        {
            panic!("original contact is absent or conflicts with exact retained history/label");
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    unreachable!()
}

fn retained_recovery_read(
    client: &cec_wallet::runtime_client::RuntimeClient,
    command: cec_wallet::runtime_ipc::TypedRuntimeCommand,
    label: &str,
    target: u64,
    deadline: Instant,
) -> cec_wallet::runtime_client::OperatorResult {
    use cec_wallet::{runtime_client::OperatorResult, runtime_ipc::ResponseStatus};
    assert!(selected_read(&command), "explicit recovery read only");
    let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
    let alias = root.join(format!("recovered/request-{label}.json"));
    let existing = alias.exists();
    let original = if existing {
        let id: String = serde_json::from_slice(&read_private(&alias, 4096)).unwrap();
        let original = client.load(&id).unwrap();
        assert_eq!(
            serde_json::to_value(original.command()).unwrap(),
            serde_json::to_value(&command).unwrap()
        );
        original
    } else {
        let original = client.retain(command.clone()).unwrap();
        publish_private(
            &alias,
            &serde_json::to_vec(original.local_request_id()).unwrap(),
        );
        original
    };
    let mut result = OperatorResult::before_delivery(client, &original).unwrap();
    if existing && selected_observation_command(&command).is_none() {
        result.response = client.query_original(&original).unwrap();
    } else if !existing {
        let intent = root.join(format!("recovered/account/saved/{label}-intent.cec"));
        client
            .reserve_output(&intent, &result)
            .unwrap()
            .finish(&result)
            .unwrap();
        result.response = client.deliver_once(&original).unwrap();
    }
    if let Some(observed) = observe_selected_original(
        client,
        &original,
        &root.join("recovered/account"),
        label,
        &serde_json::json!({"kind":"observed"}),
        target,
        (!existing).then_some(&result.response),
        deadline,
    ) {
        return observed;
    }
    loop {
        assert!(
            Instant::now() < deadline,
            "same recovery observation remains unresolved"
        );
        assert!(result.response.status != ResponseStatus::Refused);
        if result.response.status == ResponseStatus::Observed {
            return result;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        result.response = client.query_original(&original).unwrap();
    }
}

// Reconcile one already retained Confirm by a separate normal read. This
// never uses the continuation API whose incomplete branch can run Confirm.
fn original_confirmation_lookup(
    client: &cec_wallet::runtime_client::RuntimeClient,
    original: &cec_wallet::runtime_client::RetainedCommand,
    want: &serde_json::Value,
    label: &str,
    capture: &str,
    target: u64,
    deadline: Instant,
) -> cec_wallet::runtime_ipc::RuntimeResponse {
    use cec_wallet::runtime_ipc::TypedRuntimeCommand as T;
    use serde_json::json;
    let retained = client.load(original.local_request_id()).unwrap();
    assert_eq!(retained.request_sha256_hex(), original.request_sha256_hex());
    let T::Staking {
        operation: cec_wallet::dpos_owner::Command::Confirm { plan },
    } = retained.command()
    else {
        panic!("exact original retained Confirm")
    };
    assert_eq!(want["kind"], "staking_confirmation");
    assert_eq!(want["plan"], plan.as_str());
    let lookup = retained_recovery_read(
        client,
        T::Staking {
            operation: cec_wallet::dpos_owner::Command::LookupConfirmation { plan: plan.clone() },
        },
        &format!("{label}-lookup-confirmation"),
        target,
        deadline,
    );
    let value = lookup.response.staking.as_ref().unwrap();
    assert_eq!(value["schema"], "cec-dpos-confirmation-observation-v1");
    assert_eq!(value["freshness"], "current");
    assert!(
        confirmation_payload(value, plan),
        "original Confirm not durably complete; preserve without dispatching it again"
    );
    let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
    let unknown: serde_json::Value = serde_json::from_slice(&read_private(
        &root.join("retained/uncertain-original.json"),
        2 * 1024 * 1024,
    ))
    .unwrap();
    if unknown["plan"] == plan.as_str() {
        assert_eq!(value["transaction"], unknown["transaction"]);
        assert_eq!(value["height"], 41);
        assert_eq!(value["action"], unknown["prepared"]["action"]);
        assert_eq!(
            value["outputs"],
            json!(unknown["prepared"]["outputs"].as_array().unwrap().len())
        );
        assert_eq!(value["payout_atoms"], unknown["prepared"]["payout_atoms"]);
    }
    let path = root.join(format!(
        "recovered/account/saved/{capture}-confirmation-lookup-observation.cec"
    ));
    client
        .reserve_output(&path, &lookup)
        .unwrap()
        .finish(&lookup)
        .unwrap();
    publish_private(&root.join(format!("native/recovery-confirmation-lookup-{capture}.json")),
        &serde_json::to_vec(&json!({"schema":"cec-dpos-b04-original-confirm-lookup-v1",
            "original_confirm_request_id":original.local_request_id(),"original_confirm_request_sha256":original.request_sha256_hex(),
            "lookup_request_id":lookup.local_request_id,"response":lookup.response,
            "scope":"separate exact-plan read of completed original Confirm; no Confirm redelivery, preparation, proof or submission"})).unwrap());
    lookup.response
}

fn required_provider_unavailable(
    staged: &StagedRestore,
    selection: &RecoverySelection,
    password: &[u8],
    expected: &cec_core::pndr_catalog_authority::Current,
    deadline: Instant,
) -> cec_core::pndr_catalog_authority::Current {
    use std::os::unix::fs::FileTypeExt;
    let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
    let socket = root.join("p/sa/m.sock");
    let withheld = root.join("p/sa/m.sock-b04-withheld");
    assert!(!withheld.exists());
    let before = fs::symlink_metadata(&socket).unwrap();
    assert!(before.file_type().is_socket());
    let healthy_current = || {
        let (catalog, session) = NativeCatalog::begin_opening()
            .open_staged_catalog(
                staged,
                credential(selection.slot, password),
                selection.catalog_endpoints.clone(),
            )
            .unwrap();
        catalog.current_snapshot(&session).unwrap()
    };
    let original_head = healthy_current();
    assert_eq!(original_head.decision().head(), expected.decision().head());
    let fence_path = root.join("recovered/account/same-pair-fence");
    let fence = match fs::symlink_metadata(&fence_path) {
        Ok(_) => Some(read_private(&fence_path, 64 * 1024)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("existing FENCE observation failed: {error}"),
    };
    let assert_fence_unchanged = || {
        if let Some(before) = &fence {
            assert!(read_private(&fence_path, 64 * 1024).as_slice() == before.as_slice());
        } else {
            assert!(
                matches!(fs::symlink_metadata(&fence_path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
            );
        }
    };
    let control_path = root.join("native/recovery-provider-unavailable-control.json");
    if control_path.exists() {
        // The already exercised negative is retained evidence, never another
        // outage campaign. Its pins come from the independent launch selection.
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Pins {
            control_sha256: String,
            input_sha256: String,
            effects_sha256: String,
        }
        let raw = std::env::var("CEC_B04_RETAINED_PROVIDER_CONTROL_PINS").unwrap();
        assert!(raw.len() <= 1024);
        let pins: Pins = serde_json::from_str(&raw).unwrap();
        let digest = |value: &str| -> [u8; 32] {
            assert!(
                value.len() == 64
                    && value
                        .bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            );
            hex::decode(value).unwrap().try_into().unwrap()
        };
        let control: serde_json::Value = serde_json::from_slice(&pinned_private(
            &RetainedPin {
                path: control_path,
                sha256: digest(&pins.control_sha256),
            },
            65536,
        ))
        .unwrap();
        let previous: serde_json::Value = serde_json::from_slice(&pinned_private(
            &RetainedPin {
                path: root.join("native/recovery-input-restore-continue-0024.json"),
                sha256: digest(&pins.input_sha256),
            },
            262144,
        ))
        .unwrap();
        let effects: serde_json::Value = serde_json::from_slice(&pinned_private(
            &RetainedPin {
                path: root.join("native/recovery-completed-effects-restore-continue-0024.json"),
                sha256: digest(&pins.effects_sha256),
            },
            65536,
        ))
        .unwrap();
        let live_bytes = read_private(
            &PathBuf::from(std::env::var("CEC_B04_RECOVERY_INPUT").unwrap()),
            262144,
        );
        assert_eq!(
            <[u8; 32]>::from(Sha256::digest(&live_bytes)),
            digest(&std::env::var("CEC_B04_RECOVERY_SHA256").unwrap())
        );
        let live: serde_json::Value = serde_json::from_slice(&live_bytes).unwrap();
        assert_eq!(previous["capture_label"], "restore-continue-0024");
        assert_eq!(previous["completed_owner_continuation"], true);
        for field in [
            "phase",
            "selection",
            "engine_sha256",
            "config_hash",
            "authorization",
            "helper",
            "coordinator",
            "archive",
            "verifier",
            "envelope",
            "provider",
            "view_crypto",
            "view_scopes",
            "recent_pin",
            "runtime_config",
            "command",
            "completion",
            "label",
        ] {
            assert_eq!(
                previous[field], live[field],
                "retained provider-control context changed"
            );
        }
        assert_eq!(effects["schema"], "cec-dpos-b04-completed-reopen-v1");
        assert_eq!(
            effects["owner_operation"],
            serde_json::json!(selection.owner_operation)
        );
        assert_eq!(effects["disk_reopened"], true);
        assert_eq!(
            effects["effects_before_and_after_sha256"],
            serde_json::json!(completed_effects(&root.join("recovered/account")))
        );
        let elapsed = control["negative_elapsed_ms"].as_u64().unwrap();
        assert!(elapsed < 15_000);
        assert!(fence.is_some());
        assert_eq!(
            control,
            serde_json::json!({
                "boundary":"normal staged recovered Catalog current", "catalog_head":original_head.decision().head(),
                "required_provider":socket,"refused":true,"same_socket_inode_restored":true,
                "same_fence_retained":true,"fence_present_before":true,"fence_unchanged_or_absent":true,
                "healthy_same_pair_current_before_and_after":true,"new_payment_or_fence":false,
                "negative_elapsed_ms":elapsed,"parent_deadline_respected":true,
                "scope":"bounded required-provider refusal; no provider-loss availability qualification"
            })
        );
        assert_fence_unchanged();
        assert!(!withheld.exists() && Instant::now() < deadline);
        return original_head;
    }
    fs::rename(&socket, &withheld).unwrap();
    let negative_started = Instant::now();
    let negative_deadline = deadline.min(negative_started + std::time::Duration::from_secs(15));
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(negative_deadline);
        NativeCatalog::begin_opening()
            .open_staged_catalog(
                staged,
                credential(selection.slot, password),
                selection.catalog_endpoints.clone(),
            )
            .and_then(|(catalog, session)| catalog.current_snapshot(&session))
    }));
    let negative_finished = Instant::now();
    let negative_elapsed = negative_finished.duration_since(negative_started);
    // Restore the SAME live provider endpoint before asserting anything, even
    // if the owning API panicked. No key/config/provider/FENCE is replaced.
    fs::rename(&withheld, &socket).unwrap();
    let after = fs::symlink_metadata(&socket).unwrap();
    assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    assert!(negative_elapsed < std::time::Duration::from_secs(15));
    assert!(negative_finished < negative_deadline && negative_finished < deadline);
    assert_fence_unchanged();
    match refused {
        Ok(result) => assert!(
            result.is_err(),
            "required unavailable provider admitted current Catalog"
        ),
        Err(panic) => std::panic::resume_unwind(panic),
    }
    let refreshed = healthy_current();
    assert_eq!(refreshed.decision().head(), original_head.decision().head());
    assert_fence_unchanged();
    assert!(Instant::now() < deadline);
    publish_private(
        &root.join("native/recovery-provider-unavailable-control.json"),
        &serde_json::to_vec(&serde_json::json!({
            "boundary":"normal staged recovered Catalog current",
            "required_provider":socket,"refused":true,"same_socket_inode_restored":true,
            "same_fence_retained":fence.is_some(),"fence_present_before":fence.is_some(),
            "fence_unchanged_or_absent":true,"healthy_same_pair_current_before_and_after":true,"new_payment_or_fence":false,
            "catalog_head":refreshed.decision().head(),
            "negative_elapsed_ms":negative_elapsed.as_millis(),"parent_deadline_respected":true,
            "scope":"bounded required-provider refusal; no provider-loss availability qualification"
        }))
        .unwrap(),
    );
    refreshed
}

// One B04 resident Quote/Confirm pair. Each command keeps its own protected
// alias and intent. An existing Confirm is queried, never delivered again.
fn pair_request(
    wallet: &RecoveredMasterWallet,
    client: &cec_wallet::runtime_client::RuntimeClient,
    command: &cec_wallet::runtime_ipc::TypedRuntimeCommand,
    label: &str,
    completion: &serde_json::Value,
    deadline: Instant,
) -> cec_wallet::runtime_client::OperatorResult {
    use cec_wallet::{runtime_client::OperatorResult, runtime_ipc::ResponseStatus};
    assert!(matches!(
        command,
        cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment {
            operation: cec_wallet::pndr_api::Command::Quote { .. }
                | cec_wallet::pndr_api::Command::Confirm { .. }
                | cec_wallet::pndr_api::Command::Continue { .. }
        }
    ));
    let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
    let alias = root.join(format!("recovered/request-{label}.json"));
    let existed = alias.exists();
    let retained = if existed {
        let id: String = serde_json::from_slice(&read_private(&alias, 4096)).unwrap();
        let original = client.load(&id).unwrap();
        assert_eq!(
            serde_json::to_value(original.command()).unwrap(),
            serde_json::to_value(command).unwrap()
        );
        original
    } else {
        let original = client.retain(command.clone()).unwrap();
        publish_private(
            &alias,
            &serde_json::to_vec(original.local_request_id()).unwrap(),
        );
        original
    };
    let mut result = OperatorResult::before_delivery(client, &retained).unwrap();
    if existed {
        assert!(
            !selected_read(command),
            "an original Quote resumes only from persisted DATA"
        );
        result.response = client.query_original(&retained).unwrap();
    } else {
        client
            .reserve_output(
                &root.join(format!("recovered/account/saved/{label}-intent.cec")),
                &result,
            )
            .unwrap()
            .finish(&result)
            .unwrap();
        result.response = if selected_read(command) {
            client.deliver_once(&retained).unwrap()
        } else {
            let preview = wallet.preview_command(command).unwrap();
            let approval = wallet.approve(&preview).unwrap();
            client
                .deliver_once_authorized(&retained, &approval)
                .unwrap()
        };
        if matches!(
            command,
            cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment {
                operation: cec_wallet::pndr_api::Command::Continue { .. }
            }
        ) {
            client
                .reserve_output(
                    &root.join(format!(
                        "recovered/account/saved/{label}-direct-response.cec"
                    )),
                    &result,
                )
                .unwrap()
                .finish(&result)
                .unwrap();
            publish_private(
                &root.join(format!("native/{label}-direct-response.json")),
                &serde_json::to_vec(&result).unwrap(),
            );
        }
    }
    loop {
        assert!(
            Instant::now() < deadline,
            "same resident pair request remains unresolved"
        );
        assert!(result.response.status != ResponseStatus::Refused);
        if tail_complete(completion, &result.response) {
            break;
        }
        // Quote cannot be queried by command ID. A missing original reply is
        // preserved and refuses; it never causes a second live Quote.
        assert!(
            !selected_read(command),
            "original Quote reply unavailable; preserve it without renewal"
        );
        std::thread::sleep(std::time::Duration::from_millis(50));
        result.response = client.query_original(&retained).unwrap();
    }
    result
}

fn recipient_original_decision(
    input: &serde_json::Value,
    original: &cec_wallet::runtime_client::RetainedCommand,
) -> serde_json::Value {
    use serde_json::{Value, json};
    let decision = &input["recipient_original_continuation"];
    assert_eq!(
        decision["schema"],
        "cec-dpos-b04-recipient-original-decision-v1"
    );
    assert_eq!(decision.as_object().unwrap().len(), 5);
    assert_eq!(decision["command_id"].as_str(), original.command_id());
    assert!(cec_api::id(decision["transaction_id_hex"].as_str().unwrap()).is_ok());
    let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
    let files = [
        ("wallet", "native/recipient-readback-wallet.json"),
        ("node", "native/recipient-readback-node.json"),
        ("writers", "native/recipient-readback-writers.json"),
        (
            "quote",
            "native/recovery-pair-quote-recipient-send-confirm.json",
        ),
        (
            "original_confirm",
            "recovered/request-recipient-send-confirm.json",
        ),
        (
            "original_confirm_intent",
            "recovered/account/saved/recipient-send-confirm-intent.cec",
        ),
        (
            "healthy_close",
            "native/recovery-child-complete-recipient-send-readback-h44.json",
        ),
    ];
    assert_eq!(
        decision["files_sha256"].as_object().unwrap().len(),
        files.len()
    );
    for (key, path) in files {
        assert_eq!(
            decision["files_sha256"][key],
            hex::encode(Sha256::digest(&read_private(
                &root.join(path),
                8 * 1024 * 1024
            )))
        );
    }
    let wallet: Value =
        serde_json::from_slice(&read_private(&root.join(files[0].1), 262144)).unwrap();
    let node: Value =
        serde_json::from_slice(&read_private(&root.join(files[1].1), 262144)).unwrap();
    let writers: Value =
        serde_json::from_slice(&read_private(&root.join(files[2].1), 262144)).unwrap();
    assert_eq!(
        wallet["schema"],
        "cec-dpos-b04-recipient-wallet-readback-v1"
    );
    assert_eq!(wallet["command_id"], decision["command_id"]);
    let response: cec_wallet::runtime_ipc::RuntimeResponse =
        serde_json::from_slice(&serde_json::to_vec(&wallet["response"]).unwrap()).unwrap();
    assert!(response.status == cec_wallet::runtime_ipc::ResponseStatus::Observed);
    assert!(response.error_code.is_none());
    let payment = response.contact_payment.as_ref().unwrap();
    let cec_wallet::runtime_ipc::TypedRuntimeCommand::ContactPayment { operation: confirm } =
        original.command()
    else {
        panic!("original Confirm")
    };
    assert!(payment.valid_for(confirm));
    let cec_wallet::pndr_api::Response::Operation { operation } = payment else {
        panic!("actual original operation")
    };
    assert_eq!(
        operation.transaction_id_hex.as_deref(),
        decision["transaction_id_hex"].as_str()
    );
    assert!(operation.initial_protection == cec_wallet::pndr_api::InitialProtection::Established);
    assert_eq!(node["ok"], true);
    assert!(node["code"].is_null());
    assert_eq!(node["data"]["tx_id_hex"], decision["transaction_id_hex"]);
    assert_eq!(
        writers["schema"],
        "cec-dpos-b04-recipient-writer-readback-v1"
    );
    assert_eq!(writers["command_id"], decision["command_id"]);
    assert_eq!(writers["transaction"], decision["transaction_id_hex"]);
    assert_eq!(writers["height"], 43);
    assert_eq!(writers["signed_successor"], 44);
    assert_eq!(writers["departed_writer_opened"], false);
    assert_eq!(writers["financial_continuation_authorized"], false);
    assert_eq!(writers["writers"].as_array().unwrap().len(), 3);
    match decision["decision"].as_str().unwrap() {
        "continue_exact_pending" => {
            assert!(
                writers["writers"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|w| w["has_any_original_duty"] == false)
            );
            assert!(operation.financial == cec_wallet::pndr_api::FinancialState::OutcomeUncertain);
            assert_eq!(node["data"]["status"], "UNKNOWN");
            assert!(node["data"]["receipt_b64"].is_null());
        }
        "adopt_actual_receipt" => {
            let receipt: Value = serde_json::from_slice(&read_private(
                &root.join("native/recipient-send-submit-1-durable-receipt"),
                262144,
            ))
            .unwrap();
            let cert = node["data"]["receipt_b64"].as_str().unwrap();
            assert!(cec_api::decode(cert, 65536).is_ok_and(|b| !b.is_empty()));
            assert_eq!(receipt["tx_id_hex"], decision["transaction_id_hex"]);
            assert_eq!(receipt["receipt_b64"], cert);
        }
        _ => panic!("exact reviewed original decision required"),
    }
    json!(decision)
}

fn resident_quote_confirm(
    wallet: &RecoveredMasterWallet,
    client: &cec_wallet::runtime_client::RuntimeClient,
    input: &serde_json::Value,
    deadline: Instant,
) -> serde_json::Value {
    use cec_wallet::{
        pndr_api as api,
        runtime_ipc::{ResponseStatus, RuntimeResponse, TypedRuntimeCommand as T},
    };
    use serde_json::json;
    let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
    let spec = &input["quote_confirm"];
    let quote_label = spec["quote_label"].as_str().unwrap();
    let confirm_label = spec["confirm_label"].as_str().unwrap();
    for label in [quote_label, confirm_label] {
        assert!(
            !label.is_empty()
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        );
    }
    assert_ne!(quote_label, confirm_label);
    let material: [u8; 32] = serde_json::from_value(spec["command_material"].clone()).unwrap();
    let command_id = hex::encode(&material[..16]);
    let quote_command: T = typed_command_data(&input["command"]);
    let T::ContactPayment {
        operation: quote_api @ api::Command::Quote { .. },
    } = &quote_command
    else {
        panic!("resident pair requires exact Quote")
    };
    let receipt_path: PathBuf = serde_json::from_value(spec["receipt_path"].clone()).unwrap();
    assert_eq!(receipt_path.parent(), Some(root.join("native").as_path()));
    // FIRST recover the exact protected Confirm, including its original quote.
    let confirm_alias = root.join(format!("recovered/request-{confirm_label}.json"));
    let existing_confirm = confirm_alias.exists().then(|| {
        let id: String = serde_json::from_slice(&read_private(&confirm_alias, 4096)).unwrap();
        client.load(&id).unwrap()
    });
    let quote_alias = root.join(format!("recovered/request-{quote_label}.json"));
    let quote_path = root.join(format!("native/recovery-pair-quote-{confirm_label}.json"));
    let quoted: RuntimeResponse = if quote_alias.exists() {
        // Never query/reissue an old Quote. The independently pinned normal
        // DATA and its original protected observation must both survive.
        let pin = tail_pin(&input["retained_pair_quote"]);
        assert_eq!(pin.path, quote_path);
        let data: serde_json::Value =
            serde_json::from_slice(&pinned_private(&pin, 262144)).unwrap();
        assert_eq!(data["schema"], "cec-dpos-b04-original-pair-quote-v1");
        let id: String = serde_json::from_slice(&read_private(&quote_alias, 4096)).unwrap();
        let original = client.load(&id).unwrap();
        assert_eq!(
            serde_json::to_value(original.command()).unwrap(),
            serde_json::to_value(&quote_command).unwrap()
        );
        assert_eq!(data["local_request_id"], original.local_request_id());
        assert_eq!(data["request_sha256_hex"], original.request_sha256_hex());
        let protected = tail_pin(&data["protected_observation"]);
        assert_eq!(
            protected.path,
            root.join(format!(
                "recovered/account/saved/{quote_label}-observation.cec"
            ))
        );
        pinned_private(&protected, 262144);
        serde_json::from_value(data["response"].clone()).unwrap()
    } else {
        assert!(existing_confirm.is_none() && !quote_path.exists());
        let result = pair_request(
            wallet,
            client,
            &quote_command,
            quote_label,
            &json!({"kind":"observed"}),
            deadline,
        );
        assert!(
            result
                .response
                .contact_payment
                .as_ref()
                .unwrap()
                .valid_for(quote_api)
        );
        let observation = root.join(format!(
            "recovered/account/saved/{quote_label}-observation.cec"
        ));
        client
            .reserve_output(&observation, &result)
            .unwrap()
            .finish(&result)
            .unwrap();
        let original = client.load(&result.local_request_id).unwrap();
        publish_private(&quote_path, &serde_json::to_vec(&json!({"schema":"cec-dpos-b04-original-pair-quote-v1",
            "local_request_id":original.local_request_id(),"request_sha256_hex":original.request_sha256_hex(),
            "response":result.response,"protected_observation":{"path":observation,"sha256":<[u8;32]>::from(Sha256::digest(&read_private(&observation, 262144)))}})).unwrap());
        result.response
    };
    assert!(quoted.status == ResponseStatus::Observed && quoted.error_code.is_none());
    assert!(
        quoted
            .contact_payment
            .as_ref()
            .unwrap()
            .valid_for(quote_api)
    );
    let Some(api::Response::Quote { quote }) = &quoted.contact_payment else {
        panic!("actual saved Quote")
    };
    let confirm = T::ContactPayment {
        operation: api::Command::Confirm {
            command_id: command_id.clone(),
            quote: quote.clone(),
        },
    };
    if let Some(original) = &existing_confirm {
        assert_eq!(
            serde_json::to_value(original.command()).unwrap(),
            serde_json::to_value(&confirm).unwrap()
        );
    }
    // Owning Confirm checks this unchanged saved quote's expiry against its
    // selected service clock. NativeTrust's production SystemClock is separate.
    let mut continuation = None;
    if !input["recipient_original_continuation"].is_null() {
        assert_eq!(confirm_label, "recipient-send-confirm");
        let original = existing_confirm
            .as_ref()
            .expect("continuation requires original Confirm");
        let decision = recipient_original_decision(input, original);
        let response = client.query_original(original).unwrap();
        assert!(response.status == ResponseStatus::Observed && response.error_code.is_none());
        let payment = response.contact_payment.as_ref().unwrap();
        assert!(payment.valid_for(match &confirm {
            T::ContactPayment { operation } => operation,
            _ => unreachable!(),
        }));
        let api::Response::Operation { operation } = payment else {
            panic!("original operation read")
        };
        assert_eq!(
            operation.transaction_id_hex.as_deref(),
            decision["transaction_id_hex"].as_str()
        );
        let mut observed =
            cec_wallet::runtime_client::OperatorResult::before_delivery(client, original).unwrap();
        observed.response = response.clone();
        client
            .reserve_output(
                &root.join(format!(
                    "recovered/account/saved/{}-before-continue.cec",
                    input["capture_label"].as_str().unwrap()
                )),
                &observed,
            )
            .unwrap()
            .finish(&observed)
            .unwrap();
        if !receipt_path.exists() && operation.financial != api::FinancialState::VerifiedFinal {
            assert_eq!(decision["decision"], "continue_exact_pending");
            assert!(
                operation.financial == api::FinancialState::OutcomeUncertain
                    && operation.initial_protection == api::InitialProtection::Established
            );
            let continued = pair_request(
                wallet,
                client,
                &T::ContactPayment {
                    operation: api::Command::Continue {
                        command_id: command_id.clone(),
                    },
                },
                "recipient-send-confirm-continue",
                &json!({"kind":"contact_submitted","receipt_path":receipt_path}),
                deadline,
            );
            continuation = Some(
                json!({"decision":decision,"original_confirm_request_id":original.local_request_id(),
                "original_confirm_request_sha256":original.request_sha256_hex(),"continued":continued}),
            );
        }
    }
    let submitted = pair_request(
        wallet,
        client,
        &confirm,
        confirm_label,
        &json!({"kind":"contact_submitted","receipt_path":receipt_path}),
        deadline,
    );
    let T::ContactPayment {
        operation: confirm_api,
    } = &confirm
    else {
        unreachable!()
    };
    assert!(
        submitted
            .response
            .contact_payment
            .as_ref()
            .unwrap()
            .valid_for(confirm_api)
    );
    let observation = root.join(format!(
        "recovered/account/saved/{confirm_label}-{}-observation.cec",
        input["capture_label"].as_str().unwrap()
    ));
    client
        .reserve_output(&observation, &submitted)
        .unwrap()
        .finish(&submitted)
        .unwrap();
    json!({"schema":"cec-dpos-b04-quote-confirm-output-v1","quote":quoted,"submitted":submitted.response,
        "confirm_command":confirm,"quote_label":quote_label,"confirm_label":confirm_label,"continuation":continuation})
}

/// The frozen ordinary linked binary executes this selector in the source-
/// denied child. Input SHA comes from its controller's immutable invocation;
/// FullWallet bytes and adjacent files cannot supply independent trust.
#[test]
#[ignore = "exact B04 source-denied recovered SystemClock caller only"]
fn selected_saved_recovery_tail() {
    use cec_abci::{cli::NamProfileFiles, client_trust::GuardMode, genesis::ApplicationGenesis};
    use cec_wallet::{
        pndr_owner_runtime::ArchiveCodecSettings,
        pndr_recovery_kit::{KitCheckRequest, KitTrust, RecoveryFactor},
        runtime_client::OperatorResult,
        runtime_ipc::{ResponseStatus, TypedRuntimeCommand},
    };
    use serde_json::{Value, json};
    use std::sync::atomic::AtomicBool;
    let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
    assert_eq!(std::env::var("CEC_B04_ISOLATED").as_deref(), Ok("1"));
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    let deadline = tail_deadline();
    let _deadline = cec_abci::pndr_transport::request_deadline_scope(deadline);
    let input_path = PathBuf::from(std::env::var_os("CEC_B04_RECOVERY_INPUT").unwrap());
    assert!(input_path.starts_with(root.join("native")));
    let raw = read_private(&input_path, 2 * 1024 * 1024);
    assert_eq!(
        hex::encode(Sha256::digest(&raw)),
        std::env::var("CEC_B04_RECOVERY_SHA256").unwrap()
    );
    let input: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(input["schema"], "cec-dpos-b04-recovery-caller-v1");
    let selection = &input["selection"];
    assert_eq!(selection["schema"], "cec-dpos-b04-retained-recovery-v1");
    let saved: SavedRecovery = serde_json::from_value(selection["saved"].clone()).unwrap();
    assert_source_denied(&saved);
    assert!(saved.source_wallet_probe.starts_with(root.join("vault")));
    let projection: Value = serde_json::from_slice(&pinned_private(
        &tail_pin(&selection["validator_projection"]),
        2 * 1024 * 1024,
    ))
    .unwrap();
    assert_eq!(projection["schema"], "cec-dpos-b04-surviving-prefix-v1");
    let original_keys = projection["original_public_keys_hex"].as_array().unwrap();
    assert_eq!(original_keys.len(), 4);
    let authorization: Value =
        serde_json::from_slice(&pinned_private(&tail_pin(&input["authorization"]), 262144))
            .unwrap();
    let source_indices: Vec<usize> =
        serde_json::from_value(selection["source_validator_indices"].clone()).unwrap();
    let survivor_indices: Vec<usize> =
        serde_json::from_value(selection["surviving_validator_indices"].clone()).unwrap();
    assert_eq!(source_indices.len(), 1);
    assert_eq!(survivor_indices.len(), 3);
    let origin_slot =
        usize::try_from(selection["origin_validator_slot"].as_u64().unwrap()).unwrap();
    let nodes = authorization["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 4);
    assert!(origin_slot < nodes.len());
    let retained_unknown: Value = serde_json::from_slice(&read_private(
        &root.join("retained/uncertain-original.json"),
        2 * 1024 * 1024,
    ))
    .unwrap();
    let origin_pool = tail_id(&retained_unknown["exit"]["movement"]["entry"]["destination_pool"]);
    assert_eq!(selection["origin_pool_hex"], hex::encode(origin_pool));
    let origin_matches = nodes
        .iter()
        .enumerate()
        .filter(|(_, node)| node["pool_id_hex"] == selection["origin_pool_hex"])
        .map(|(slot, _)| slot)
        .collect::<Vec<_>>();
    assert_eq!(origin_matches, vec![origin_slot]);
    let source_index = source_indices[0];
    assert!(source_index < original_keys.len());
    assert_eq!(
        nodes[origin_slot]["comet_public_key_hex"],
        original_keys[source_index]
    );
    assert!(
        fs::File::open(root.join(format!("native/producer-custody/native-{source_index}")))
            .is_err()
    );
    assert!(
        fs::File::open(root.join(format!("native/cec-certificates/db-{origin_slot}/CURRENT")))
            .is_err()
    );
    assert!(
        fs::File::open(root.join(format!(
            "native/cec-certificates/identity-{origin_slot}/cec-signing-key.bin"
        )))
        .is_err()
    );
    assert!(
        fs::File::open(root.join(format!("native/validators/v{origin_slot}/transport-key")))
            .is_err()
    );
    let expected_survivors: Vec<usize> = (0..4)
        .filter(|index| !source_indices.contains(index))
        .collect();
    assert_eq!(survivor_indices, expected_survivors);
    assert_eq!(
        projection["surviving_native_indices"],
        serde_json::to_value(&survivor_indices).unwrap()
    );
    assert_eq!(
        saved.original_validator_probe,
        root.join(format!(
            "native/producer-custody/native-{}",
            source_indices[0]
        ))
    );
    for index in survivor_indices {
        let slots = nodes
            .iter()
            .enumerate()
            .filter(|(_, node)| node["comet_public_key_hex"] == original_keys[index])
            .map(|(slot, _)| slot)
            .collect::<Vec<_>>();
        assert_eq!(slots.len(), 1);
        let slot = slots[0];
        assert!(
            fs::File::open(root.join(format!("native/producer-custody/native-{index}"))).is_err()
        );
        assert!(
            fs::File::open(root.join(format!("native/cec-certificates/db-{slot}/CURRENT")))
                .is_err()
        );
        assert!(
            fs::File::open(root.join(format!(
                "native/cec-certificates/identity-{slot}/cec-signing-key.bin"
            )))
            .is_err()
        );
        assert!(
            fs::File::open(root.join(format!("native/validators/v{slot}/transport-key"))).is_err()
        );
        assert!(
            fs::File::open(root.join(format!("native/surviving-producer-custody/native-{index}")))
                .is_err()
        );
    }
    for path in [
        root.join("vault/account/runtime-client"),
        root.join("vault/account/wallet"),
        root.join("w/p/original"),
        root.join("native/driver-decisions/0000-request.json"),
    ] {
        assert!(
            fs::File::open(path).is_err(),
            "original signing/bootstrap material remains visible"
        );
    }
    let selected = RecoverySelection {
        destination_vault: serde_json::from_value(selection["destination_vault"].clone()).unwrap(),
        vault_id: tail_id(&selection["vault_id"]),
        stage_operation: tail_id(&selection["stage_operation"]),
        owner_operation: tail_id(&selection["owner_operation"]),
        slot: [0xb4; 16],
        account: DerivationPath {
            version: cec_wallet_keys::DerivationVersion::DevV1,
            network_namespace: tail_id(&selection["account"]["namespace"]),
            account_index: u32::try_from(selection["account"]["index"].as_u64().unwrap()).unwrap(),
            purpose: cec_wallet_keys::Purpose::FinancialSeed,
        },
        catalog_endpoints: [root.join("p/sa/m.sock"), root.join("p/sb/m.sock")],
    };
    assert_eq!(selected.destination_vault, root.join("recovered/vault"));
    let expected = &selection["expected_account"];
    let expected = ExpectedKitAccount {
        owner: tail_id(&expected["owner"]),
        network: tail_id(&expected["network"]),
        config: tail_id(&expected["config"]),
        profile: tail_id(&expected["profile"]),
        genesis: tail_id(&expected["genesis"]),
        association: tail_id(&expected["association"]),
    };
    let trust = &selection["trust"];
    let trust = KitTrust {
        original: hex::decode(trust["original"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap(),
        receive_root: tail_id(&trust["receive_root"]),
        change_root: tail_id(&trust["change_root"]),
        required_until: trust["required_until"].as_u64().unwrap(),
        transport: serde_json::from_value(trust["transport"].clone()).unwrap(),
    };
    let checker = OfflineChecker {
        worker: tail_worker(&input["archive"]),
        workspace: root.join("retained/check"),
    };
    let crypto = tail_worker(&input["view_crypto"]);
    let scopes = tail_worker(&input["view_scopes"]);
    let helpers = cec_disclosure::account_view::PinnedHelpers::pin(
        &crypto.path,
        crypto.sha256,
        &scopes.path,
        scopes.sha256,
    )
    .unwrap();
    let request = OwnerRestoreRequest {
        kit: KitCheckRequest {
            trust,
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            // Provenance label only: native restore uses the checked embedded factors.
            kit: saved.package.clone(),
            worker: tail_worker(&input["archive"]),
            workspace: root.join("retained/restore-kit-check"),
        },
        destination: cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT.into(),
        coordinator: root.join("p/c.sock"),
        archive_verifier: tail_worker(&input["verifier"]),
        envelope_worker: tail_worker(&input["envelope"]),
        provider_worker: tail_worker(&input["provider"]),
        history_helper: tail_worker(&input["helper"]),
        engine_genesis: root.join("native/engine-genesis.json"),
        clock: root.join("clock"),
        archive_codec: ArchiveCodecSettings::DposI5LocalV1,
        timeout_seconds: deadline
            .saturating_duration_since(Instant::now())
            .as_secs()
            .min(900),
    };
    let destination_password = read_private(&root.join("retained/destination-password"), 32);
    assert_eq!(destination_password.len(), 32);
    let profile = NamProfileFiles::load(&root.join("native/profile")).unwrap();
    let authorization = tail_pin(&input["authorization"]);
    assert!(
        authorization.path == root.join("native/pndr-local-authorization.json")
            || authorization.path == root.join("native/pndr-local-authorization-current-01.json")
            || authorization.path == root.join("native/pndr-local-authorization-current-02.json")
    );
    let authorization = pinned_private(&authorization, 262144);
    let helper = tail_worker(&input["helper"]);
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_b04_local_with_cancel(
            &helper.path,
            &root.join("native/engine-genesis.json"),
            tail_id(&input["engine_sha256"]),
            tail_id(&input["config_hash"]),
            profile.artifacts(),
            profile.trust(),
            &authorization,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap(),
    );
    assert!(genesis.ledger().descriptor().dpos_b04_local());
    assert_eq!(
        genesis.ledger().staking().unwrap().config().epoch_blocks(),
        5
    );
    let phase = input["phase"].as_str().unwrap();
    let restore_continuation = input["restore_continuation"].as_bool().unwrap();
    let pending_engine_continuation = input["pending_engine_continuation"].as_bool().unwrap();
    let completed_owner_continuation = input["completed_owner_continuation"].as_bool().unwrap();
    assert!(!restore_continuation || phase == "restore");
    assert!(!pending_engine_continuation || restore_continuation);
    assert!(!completed_owner_continuation || restore_continuation);
    assert!(!(pending_engine_continuation && completed_owner_continuation));
    // FullWallet staging and authenticated current Catalog precede original
    // coordinator materialization. Path-bound export copies are not inputs.
    let (staged, owner, imported_coordinator) = if phase == "restore" && !restore_continuation {
        assert!(
            !request.destination.exists() && !selected.destination_vault.exists(),
            "partial original restore needs explicit original-state reopening"
        );
        let package_password = read_private(&root.join("retained/package-password"), 32);
        let expected_bytes = pinned_private(&saved.expectations, 8 * 1024 * 1024);
        let check_package = |path: &Path| {
            RestoreOpening::begin(
                &selected.destination_vault,
                selected.vault_id,
                selected.stage_operation,
            )
            .unwrap()
            .prepare_saved(
                path,
                RestoreExpectations::decode(&expected_bytes).unwrap(),
                MethodMaterial::Password {
                    slot: [0xb4; 16],
                    password: Zeroizing::new(package_password.to_vec()),
                },
                &checker,
                &helpers,
            )
        };
        let missing = root.join("retained/missing-full-wallet.cec");
        assert!(!missing.exists());
        assert!(check_package(&missing).is_err());
        let mut truncated = read_private(
            &saved.package,
            cec_wallet::wallet_recovery_package::MAX_CIPHERTEXT,
        );
        assert!(truncated.pop().is_some());
        let refused = root.join("native/recovery-refused-eof.cec");
        if refused.exists() {
            assert!(
                read_private(
                    &refused,
                    cec_wallet::wallet_recovery_package::MAX_CIPHERTEXT
                )
                .as_slice()
                    == truncated.as_slice()
            );
        } else {
            publish_private(&refused, &truncated);
        }
        assert!(check_package(&refused).is_err());
        assert!(
            !selected.destination_vault.exists() && !request.destination.exists(),
            "package refusal made no destination or FENCE effect"
        );
        let identity = read_private(&root.join("retained/companion-identity"), 4096);
        let identity: age::x25519::Identity =
            std::str::from_utf8(&identity).unwrap().parse().unwrap();
        recover_saved(
            &saved,
            &selected,
            [0xb4; 16],
            &package_password,
            &destination_password,
            &identity,
            &checker,
            &helpers,
            request,
            &expected,
            &genesis,
            tail_worker(&input["coordinator"]),
            input["capture_label"].as_str().unwrap(),
            deadline,
        )
    } else {
        assert!(restore_continuation || matches!(phase, "execute" | "query"));
        reopen_saved(
            &saved,
            &selected,
            &destination_password,
            &checker,
            &helpers,
            request,
            &expected,
            &genesis,
            tail_worker(&input["coordinator"]),
            input["capture_label"].as_str().unwrap(),
            restore_continuation,
            pending_engine_continuation,
            completed_owner_continuation,
            deadline,
        )
    };
    let report = owner.recovery_report().unwrap();
    assert!(report.disk_reopened && report.writer_generation > 0);
    let pin = tail_pin(&input["live_recent_pin"]);
    let live_pin =
        cec_abci::client_trust::IndependentHeaderPin::from_json(&pinned_private(&pin, 4096))
            .unwrap();
    assert_eq!(
        pin.path,
        root.join(format!(
            "native/independent-pin-{}.json",
            live_pin.header_height()
        ))
    );
    let live_history_target = live_pin.header_height().checked_sub(1).unwrap();
    assert!(
        live_history_target >= report.verified_height,
        "live Start may not rewind the restored owner"
    );
    let trust = NativeTrustInput::new(
        pin.sha256,
        "B04 independently retained recent signed producer pin".into(),
        pin.path,
        helper.path,
        root.join("native/engine-genesis.json"),
        root.join("native/public/blocks"),
        root.join("host-continuity"),
        GuardMode::Open,
    )
    .unwrap();
    // Reuse surviving independent fork/time floors; restored custody may not
    // create a new empty guard or renew an expired anchor.
    assert!(root.join("host-continuity").exists());
    let config: OwnerRuntimeConfig =
        serde_json::from_value(input["runtime_config"].clone()).unwrap();
    // B04 query continuations use the same admitted full-owner Start. The
    // retained command path below still loads and queries its original alias.
    let mut wallet = start_recovered(
        owner,
        selected.slot,
        &destination_password,
        config,
        genesis,
        &trust,
        live_history_target,
        deadline,
    );
    for directory in [
        root.join("recovered/account/saved"),
        root.join("recovered/account/runtime-client"),
    ] {
        if !directory.exists() {
            use std::os::unix::fs::DirBuilderExt;
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
            fs::File::open(directory.parent().unwrap())
                .unwrap()
                .sync_all()
                .unwrap();
        }
    }
    let client = wallet
        .client(
            &root.join("r"),
            &root.join("recovered/account/runtime-client"),
        )
        .unwrap();
    if !input["quote_confirm"].is_null() {
        assert_eq!(phase, "execute");
        let paired = resident_quote_confirm(&wallet, &client, &input, deadline);
        publish_private(
            &root.join(format!(
                "native/recovery-output-{}.json",
                input["capture_label"].as_str().unwrap()
            )),
            &serde_json::to_vec(&paired).unwrap(),
        );
        drop(client);
        let report = wallet
            .close()
            .unwrap()
            .expect("resident paired actor closed");
        assert!(report.terminal_error.is_none());
        drop(staged);
        imported_coordinator.close();
        println!(
            "B04_RECOVERED_PAIR_PASS same_actor=true original_quote=true native_confirm=true healthy_close=true"
        );
        return;
    }
    let label = input["label"].as_str().unwrap();
    let capture_label = input["capture_label"].as_str().unwrap();
    assert!(
        !label.is_empty()
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    );
    let command: TypedRuntimeCommand = if phase == "restore" {
        let unknown: Value = serde_json::from_slice(&read_private(
            &root.join("retained/uncertain-original.json"),
            2 * 1024 * 1024,
        ))
        .unwrap();
        TypedRuntimeCommand::Staking {
            operation: cec_wallet::dpos_owner::Command::LookupPlan {
                plan: unknown["plan"]
                    .as_str()
                    .expect("exact archived original plan")
                    .into(),
            },
        }
    } else {
        typed_command_data(&input["command"])
    };
    if let TypedRuntimeCommand::DisclosurePreview { selector } = &command {
        // Opening-bearing views deliberately use their dedicated public API,
        // never a retained RuntimeRecord or a synthesized runtime reply.
        assert_eq!(phase, "execute");
        let view = client.disclosure_preview(selector.clone()).unwrap();
        assert!(view.valid() && view.matches_selector(selector));
        assert_eq!(view.network, expected.network);
        assert_eq!(view.config, expected.config);
        assert_eq!(view.profile, expected.profile);
        assert_eq!(view.genesis, expected.genesis);
        let projection = json!({"schema":"cec-dpos-b04-disclosure-observation-v1",
            "api":"RuntimeClient::disclosure_preview","selector":selector,
            "transaction_id":view.transaction_id,"output_index":view.output_index,
            "asset_id":view.asset_id,"atomic_amount":view.atomic_amount,"commitment":view.commitment,
            "network":view.network,"config":view.config,"profile":view.profile,"genesis":view.genesis,
            "pinned_target":live_history_target});
        publish_private(
            &root.join(format!("native/recovery-output-{capture_label}.json")),
            &serde_json::to_vec(&projection).unwrap(),
        );
        drop(client);
        let report = wallet
            .close()
            .unwrap()
            .expect("disclosure read actor closed");
        assert!(report.terminal_error.is_none());
        drop(staged);
        imported_coordinator.close();
        println!("B04_DISCLOSURE_PREVIEW_PASS dedicated_api=true healthy_close=true");
        return;
    }
    // The destination retains its own new observation command before delivery.
    // It never imports the lost source IPC journal or redelivers its UNKNOWN.
    let alias = root.join(format!("recovered/request-{label}.json"));
    let (original, delivered) = if alias.exists() {
        let id: String = serde_json::from_slice(&read_private(&alias, 4096)).unwrap();
        let original = client.load(&id).unwrap();
        assert_eq!(
            serde_json::to_value(original.command()).unwrap(),
            serde_json::to_value(&command).unwrap()
        );
        (original, true)
    } else {
        assert_ne!(
            phase, "query",
            "query requires the exact retained destination command"
        );
        let original = client.retain(command.clone()).unwrap();
        publish_private(
            &alias,
            &serde_json::to_vec(original.local_request_id()).unwrap(),
        );
        (original, false)
    };
    let mut result = OperatorResult::before_delivery(&client, &original).unwrap();
    let is_confirmation = matches!(
        &command,
        TypedRuntimeCommand::Staking {
            operation: cec_wallet::dpos_owner::Command::Confirm { .. }
        }
    );
    if delivered {
        if !is_confirmation && selected_observation_command(&command).is_none() {
            result.response = client.query_original(&original).unwrap();
        }
    } else {
        let intent = root.join(format!("recovered/account/saved/{label}-intent.cec"));
        client
            .reserve_output(&intent, &result)
            .unwrap()
            .finish(&result)
            .unwrap();
        result.response = if selected_read(&command) {
            client.deliver_once(&original).unwrap()
        } else {
            let preview = wallet.preview_command(&command).unwrap();
            let approval = wallet.approve(&preview).unwrap();
            client
                .deliver_once_authorized(&original, &approval)
                .unwrap()
        };
    }
    if is_confirmation {
        if !delivered {
            assert!(result.response.status != ResponseStatus::Refused);
            client
                .reserve_output(
                    &root.join(format!(
                        "recovered/account/saved/{capture_label}-direct-confirm-response.cec"
                    )),
                    &result,
                )
                .unwrap()
                .finish(&result)
                .unwrap();
        }
        result.response = original_confirmation_lookup(
            &client,
            &original,
            &input["completion"],
            label,
            capture_label,
            live_history_target,
            deadline,
        );
    }
    let selected_observed = observe_selected_original(
        &client,
        &original,
        &root.join("recovered/account"),
        capture_label,
        &input["completion"],
        live_history_target,
        (!delivered).then_some(&result.response),
        deadline,
    );
    let separate_observation = selected_observed.is_some();
    if let Some(observed) = selected_observed {
        result = observed;
    }
    loop {
        assert!(
            Instant::now() < deadline,
            "same destination command remains unresolved; no implicit redelivery"
        );
        assert!(!matches!(result.response.status, ResponseStatus::Refused));
        if separate_observation || tail_complete(&input["completion"], &result.response) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        assert!(
            !is_confirmation,
            "completed original confirmation lookup must not fall back to Status"
        );
        result.response = client.query_original(&original).unwrap();
    }
    if phase == "restore" {
        let unknown: Value = serde_json::from_slice(&read_private(
            &root.join("retained/uncertain-original.json"),
            2 * 1024 * 1024,
        ))
        .unwrap();
        let data = result.response.staking.as_ref().unwrap();
        assert_eq!(data["schema"], "cec-dpos-retained-plan-v2");
        assert_eq!(data["freshness"], "retained");
        assert_eq!(data["audited"], true);
        assert_eq!(data["proof_started"], true);
        assert_eq!(data["plan"], unknown["plan"]);
        assert_eq!(data["transaction"], unknown["transaction"]);
        assert_eq!(data["candidate_sha256"], unknown["candidate_sha256"]);
        // Capture retained the pre-transport UNKNOWN. The owning archived
        // projection prefers the later authenticated reply of that SAME job.
        for key in ["plan", "transaction", "candidate_sha256"] {
            assert_eq!(data["submission_reply"][key], data[key]);
            assert_eq!(unknown["submission_reply"][key], data[key]);
        }
        assert_eq!(
            unknown["submission_reply"]["submission"],
            json!({
                "status":"UNKNOWN","observation":"SUBMIT_INTENT_RETAINED"
            })
        );
        assert_eq!(
            data["submission_reply"]["submission"],
            json!({
                "status":"UNKNOWN","observation":"TRANSPORT_UNCERTAIN","api_code":"UNAVAILABLE"
            })
        );
        assert_eq!(data["submission_storage"]["original"], "archived");
        assert_eq!(data["submission_storage"]["continuation_result"], "absent");
        assert!(data["submission_continuation"].is_null());
        assert!(data["confirmed"].is_null());
        let included: Value = serde_json::from_slice(&read_private(
            &root.join("native/original-unknown-included-readiness.json"),
            65536,
        ))
        .unwrap();
        assert_eq!(
            included,
            json!({"height":41,"authenticated_by":42,
            "transaction":data["transaction"],"candidate_sha256":data["candidate_sha256"]})
        );
        assert_eq!(
            unknown["actual_durable_receipt"]["tx_id_hex"],
            data["transaction"]
        );
        assert_eq!(live_pin.header_height(), 42);
        assert_eq!(live_history_target, 41);
        publish_private(&root.join(format!("native/recovery-unknown-observations-{capture_label}.json")),
            &serde_json::to_vec(&json!({"schema":"cec-dpos-b04-unknown-observation-chronology-v1",
                "local_lookup_request":original.local_request_id(),"plan":data["plan"],
                "transaction":data["transaction"],"candidate_sha256":data["candidate_sha256"],
                "source_capture_observation":unknown["submission_reply"],
                "recovered_archived_observation":data["submission_reply"],"submission_storage":data["submission_storage"],
                "authenticated_inclusion":included,"live_recent_pin":input["live_recent_pin"],
                "confirmed":data["confirmed"],"scope":"same original UNKNOWN job, later archived transport observation; LookupPlan query only, no Submit or Confirm"})).unwrap());

        // LookupPlan owns original proof/submission identity, not preparation
        // fields. Ask the separate normal read-only owner consumer for the
        // retained Close terms and their complete private dependency checks.
        let close = cec_wallet::dpos_owner::Command::Close {
            fee: unknown["prepared"]["fee"].as_u64().unwrap(),
            claim: unknown["exit"]["exit_claim"].as_str().unwrap().to_owned(),
            admission: crate::WalletAdmissionPolicy::NoExpiration,
        };
        let preparation = retained_recovery_read(
            &client,
            TypedRuntimeCommand::Staking {
                operation: cec_wallet::dpos_owner::Command::LookupPreparation {
                    original: Box::new(close.clone()),
                },
            },
            "restore-preparation",
            live_history_target,
            deadline,
        );
        let prepared = preparation.response.staking.as_ref().unwrap();
        assert_eq!(prepared["schema"], "cec-dpos-retained-preparation-v1");
        assert_eq!(prepared["freshness"], "current");
        assert!(prepared["retained"] == true && prepared["audited"] == true);
        assert_eq!(prepared["original"], serde_json::to_value(close).unwrap());
        assert_eq!(
            prepared["input_claims"],
            json!([unknown["exit"]["exit_claim"]])
        );
        for key in [
            "plan",
            "action",
            "inputs",
            "outputs",
            "fee",
            "payout_atoms",
            "funding_inputs",
            "policy",
        ] {
            assert_eq!(prepared[key], unknown["prepared"][key]);
        }
        assert_eq!(prepared["transaction"], data["transaction"]);
        assert_eq!(prepared["proof_started"], data["proof_started"]);
        assert_eq!(prepared["confirmed"], data["confirmed"]);
        // The normal owning read derives this position from the authenticated
        // live F41 view and checks claim/funding consumption by the exact TX.
        assert_eq!(prepared["included"], json!([included["height"], 0]));
        assert!(prepared["confirmed"].is_null());
        let observation = root.join("recovered/account/saved/restore-preparation-observation.cec");
        client
            .reserve_output(&observation, &preparation)
            .unwrap()
            .finish(&preparation)
            .unwrap();
        publish_private(
            &root.join("native/recovery-preparation-observation.json"),
            &serde_json::to_vec(&preparation.response).unwrap(),
        );
    }
    let observation = root.join(format!(
        "recovered/account/saved/{capture_label}-observation.cec"
    ));
    client
        .reserve_output(&observation, &result)
        .unwrap()
        .finish(&result)
        .unwrap();
    let output = root.join(format!("native/recovery-output-{capture_label}.json"));
    publish_private(&output, &serde_json::to_vec(&result.response).unwrap());
    drop(client);
    let report = wallet
        .close()
        .unwrap()
        .expect("recovered actor owned and closed");
    assert!(report.terminal_error.is_none());
    drop(staged);
    imported_coordinator.close();
    println!(
        "B04_RECOVERED_NORMAL_PASS {}",
        json!({"phase":phase,"source_denied":true,
        "original_validator_denied":true,"real_system_clock":true,"same_original_retained":true})
    );
}
