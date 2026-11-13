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
    pndr_recovery_kit::{ExpectedKitAccount, SoftwareRecoveryKitV1},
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
fn private_directory(path: &Path) {
    use std::os::unix::fs::DirBuilderExt;
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
            assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            assert_eq!(metadata.mode() & 0o7777, 0o700);
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            fs::DirBuilder::new().mode(0o700).create(path).unwrap();
            fs::File::open(path.parent().unwrap())
                .unwrap()
                .sync_all()
                .unwrap();
        }
        Err(error) => panic!("private imported directory unavailable: {error}"),
    }
}
fn kit_again(
    request: &cec_wallet::pndr_recovery_kit::KitCheckRequest,
) -> cec_wallet::pndr_recovery_kit::KitCheckRequest {
    static NEXT_WORKSPACE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let parent = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT).join("kit-checks");
    private_directory(&parent);
    // The public checker creates its leaf itself. This nonce names scratch
    // only; it creates no package, custody identity, clock authority or key.
    let nonce = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let workspace = parent.join(format!(
        "check-{}-{nonce}-{}",
        std::process::id(),
        NEXT_WORKSPACE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    assert!(
        matches!(fs::symlink_metadata(&workspace),Err(error) if error.kind()==std::io::ErrorKind::NotFound)
    );
    cec_wallet::pndr_recovery_kit::KitCheckRequest {
        trust: request.trust.clone(),
        factor: cec_wallet::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
        kit: request.kit.clone(),
        worker: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin {
            path: request.worker.path.clone(),
            sha256: request.worker.sha256,
        },
        workspace,
    }
}
fn imported_files(
    path: &Path,
    roles: &[cec_wallet::pndr_recovery_kit::KitFileRole],
) -> std::collections::BTreeMap<String, [u8; 32]> {
    let mut expected = roles
        .iter()
        .map(|role| role.file_name().to_owned())
        .collect::<std::collections::BTreeSet<_>>();
    expected.extend(["original", "software-backend", "kit-materialized"].map(str::to_owned));
    let mut actual = std::collections::BTreeMap::new();
    for entry in fs::read_dir(path).unwrap() {
        let path = entry.unwrap().path();
        let name = path.file_name().unwrap().to_str().unwrap().to_owned();
        assert!(
            expected.remove(&name),
            "unrecognized imported private input"
        );
        let bytes = read_private(&path, 3 * 1024 * 1024);
        actual.insert(name, Sha256::digest(&bytes).into());
    }
    assert!(
        expected.is_empty(),
        "incomplete original materialization remains guarded"
    );
    assert_eq!(
        read_private(&path.join("kit-materialized"), 64).as_slice(),
        b"CEC-S26-ORIGINAL-INPUTS-ONLY\n"
    );
    actual
}

/// One destination-owned imported coordinator. Provider mode 2 remains owned
/// by the outer service invocation; mode 3 starts no provider or new enrollment.
pub struct SavedCoordinator {
    child: Option<std::process::Child>,
    cleanup_deadline: Instant,
}
impl SavedCoordinator {
    #[allow(clippy::too_many_arguments)]
    pub fn start(
        owner: &str,
        kit: cec_wallet::pndr_recovery_kit::KitCheckRequest,
        expected: &ExpectedKitAccount,
        coordinator: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin,
        label: &str,
        deadline: Instant,
    ) -> Self {
        use std::os::unix::{fs::FileTypeExt, process::CommandExt};
        let root = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT);
        let index = match owner {
            "p" => 0,
            "q" => 1,
            _ => panic!("exact B04 original/independent-recipient coordinator"),
        };
        assert!(
            !label.is_empty()
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        );
        assert!(Instant::now() < deadline);
        private_directory(&root.join("imports"));
        let base = root.join("imports").join(owner);
        private_directory(&base);
        let originals = base.join("originals");
        let checked =
            SoftwareRecoveryKitV1::self_check_expected(&kit_again(&kit), expected).unwrap();
        assert!(checked.report.read_back_authenticated);
        if originals.exists() {
            private_directory(&originals);
            let existing = imported_files(&originals, &checked.roles);
            // Reopen only exact authenticated original bytes. A failed or
            // partial prior materialization is preserved, never completed from
            // a fresh key, reset, or a source-private fallback.
            let scratch = base.join(format!(
                "verified-{}",
                hex::encode(
                    cec_wallet::wallet_recovery_package::portable::random_package_id().unwrap()
                )
            ));
            SoftwareRecoveryKitV1::materialize(&cec_wallet::pndr_recovery_kit::KitImportRequest {
                check: kit_again(&kit),
                destination: scratch.clone(),
            })
            .unwrap();
            assert_eq!(existing, imported_files(&scratch, &checked.roles));
            fs::remove_dir_all(&scratch).unwrap();
            fs::File::open(&base).unwrap().sync_all().unwrap();
        } else {
            SoftwareRecoveryKitV1::materialize(&cec_wallet::pndr_recovery_kit::KitImportRequest {
                check: kit_again(&kit),
                destination: originals.clone(),
            })
            .unwrap();
            imported_files(&originals, &checked.roles);
        }
        assert_eq!(
            read_private(&originals.join("original"), 160).as_slice(),
            kit.trust.original
        );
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
        for path in [root.to_owned(), root.join("clock"), kit.worker.path.clone()] {
            let bytes = path.as_os_str().as_encoded_bytes();
            plan.extend(u32::try_from(bytes.len()).unwrap().to_be_bytes());
            plan.extend(bytes);
        }
        plan.extend(kit.worker.sha256);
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
        request: &CreateWallet,
        expected: &ExpectedKitAccount,
        archive: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin,
        coordinator: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin,
        label: &str,
        deadline: Instant,
    ) -> Self {
        assert_eq!(
            request.directory,
            Path::new(cec_core::pndr_dpos_b04_binding::RECIPIENT_ROOT)
        );
        let kit = request.directory.join("saved/imported-coordinator-kit.cec");
        let card = request
            .directory
            .join("saved/imported-coordinator-card.cec");
        if !kit.exists() && !card.exists() {
            let action = wallet
                .recovery_export_preview(session, &kit, &card)
                .unwrap();
            let approval = wallet
                .authorize_sensitive(
                    session,
                    action.authorization_preview(),
                    credential(slot, password),
                )
                .unwrap();
            wallet.export_recovery(session, action, &approval).unwrap();
        } else {
            assert!(
                kit.is_file() && card.is_file(),
                "partial original export remains guarded"
            );
        }
        let trust =
            cec_wallet::wallet_recovery_package::parse_card(&read_private(&card, 65536)).unwrap();
        let workspace = Path::new(cec_core::pndr_dpos_b04_binding::RUN_ROOT)
            .join("recipient-coordinator-check");
        Self::start(
            "q",
            cec_wallet::pndr_recovery_kit::KitCheckRequest {
                trust,
                factor: cec_wallet::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
                kit,
                worker: archive,
                workspace,
            },
            expected,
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
    deadline: Instant,
) -> (StagedRestore, RecoveredMasterOwner) {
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
    // This original software kit/card remains a separate retained dependency.
    // Its independent account expectation is never read out of the package.
    let card = pinned_private(&saved.card, 64 * 1024);
    assert!(cec_wallet::wallet_recovery_package::parse_card(&card).unwrap() == request.kit.trust);
    let checked_kit =
        SoftwareRecoveryKitV1::self_check_expected(&kit_again(&request.kit), expected_account)
            .expect("complete independent original kit");
    assert!(checked_kit.report.read_back_authenticated);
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
    let owner = restore_selected_owner(
        &staged,
        selection,
        destination_password,
        checker,
        helpers,
        current,
        request,
    );
    (staged, owner)
}

/// A later invocation opens the already selected destination and original
/// owner recovery operation. No package reimport or second Catalog recovery is
/// selected just because the original invocation's reply was lost.
#[allow(clippy::too_many_arguments)]
pub fn reopen_saved(
    saved: &SavedRecovery,
    selection: &RecoverySelection,
    destination_password: &[u8],
    checker: &OfflineChecker,
    helpers: &cec_disclosure::account_view::PinnedHelpers,
    request: OwnerRestoreRequest,
    deadline: Instant,
) -> (StagedRestore, RecoveredMasterOwner) {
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
    drop(catalog);
    let owner = restore_selected_owner(
        &staged,
        selection,
        destination_password,
        checker,
        helpers,
        current,
        request,
    );
    (staged, owner)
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
) -> RecoveredMasterOwner {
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
    let owner = admission
        .restore(credential(selection.slot, destination_password))
        .unwrap();
    assert!(owner.recovery_report().unwrap().disk_reopened);
    assert!(owner.recovery_report().unwrap().writer_generation > 0);
    owner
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
    deadline: Instant,
) -> RecoveredMasterWallet {
    assert!(Instant::now() < deadline);
    let config = owner.configure_runtime(config).unwrap();
    let mut wallet = owner.open(credential(slot, password)).unwrap();
    wallet
        .provision_chain_trust(genesis.clone(), trust, deadline)
        .unwrap();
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
        "staking_submission" => {
            data.is_some_and(|v| v["plan"] == want["plan"] && v["submission_reply"].is_object())
        }
        "staking_confirmation" => data.is_some_and(|v| {
            v["plan"] == want["plan"] && (v["completed"] == true || v["confirmed"].is_array())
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

fn retained_recovery_read(
    client: &cec_wallet::runtime_client::RuntimeClient,
    command: cec_wallet::runtime_ipc::TypedRuntimeCommand,
    label: &str,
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
    if existing {
        result.response = client.query_original(&original).unwrap();
    } else {
        let intent = root.join(format!("recovered/account/saved/{label}-intent.cec"));
        client
            .reserve_output(&intent, &result)
            .unwrap()
            .finish(&result)
            .unwrap();
        result.response = client.deliver_once(&original).unwrap();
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

fn required_provider_unavailable(
    staged: &StagedRestore,
    selection: &RecoverySelection,
    password: &[u8],
    deadline: Instant,
) {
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
        let current = catalog.current_snapshot(&session).unwrap();
        current.decision().head()
    };
    let original_head = healthy_current();
    let fence_path = root.join("recovered/account/same-pair-fence");
    let fence = read_private(&fence_path, 64 * 1024);
    fs::rename(&socket, &withheld).unwrap();
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let cutoff = deadline.min(Instant::now() + std::time::Duration::from_secs(15));
        let _deadline = cec_abci::pndr_transport::request_deadline_scope(cutoff);
        NativeCatalog::begin_opening()
            .open_staged_catalog(
                staged,
                credential(selection.slot, password),
                selection.catalog_endpoints.clone(),
            )
            .and_then(|(catalog, session)| catalog.current_snapshot(&session))
    }));
    // Restore the SAME live provider endpoint before asserting anything, even
    // if the owning API panicked. No key/config/provider/FENCE is replaced.
    fs::rename(&withheld, &socket).unwrap();
    let after = fs::symlink_metadata(&socket).unwrap();
    assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    assert!(read_private(&fence_path, 64 * 1024).as_slice() == fence.as_slice());
    match refused {
        Ok(result) => assert!(
            result.is_err(),
            "required unavailable provider admitted current Catalog"
        ),
        Err(panic) => std::panic::resume_unwind(panic),
    }
    assert_eq!(healthy_current(), original_head);
    assert!(read_private(&fence_path, 64 * 1024).as_slice() == fence.as_slice());
    publish_private(
        &root.join("native/recovery-provider-unavailable-control.json"),
        &serde_json::to_vec(&serde_json::json!({
            "boundary":"normal staged recovered Catalog current",
            "required_provider":socket,"refused":true,"same_socket_inode_restored":true,
            "same_fence_retained":true,"healthy_same_pair_current_before_and_after":true,"new_payment_or_fence":false,
            "scope":"bounded required-provider refusal; no provider-loss availability qualification"
        }))
        .unwrap(),
    );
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
    assert_eq!(source_indices.len(), 2);
    assert_ne!(source_indices[0], source_indices[1]);
    for (node, index) in source_indices.iter().enumerate() {
        assert!(*index < 4);
        assert_eq!(
            authorization["nodes"][node]["comet_public_key_hex"],
            original_keys[*index]
        );
        assert!(
            fs::File::open(root.join(format!("native/producer-custody/native-{index}"))).is_err()
        );
    }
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
        assert!(
            fs::File::open(root.join(format!("native/surviving-producer-custody/native-{index}")))
                .is_err()
        );
    }
    for path in [
        root.join("native/cec-certificates/v0"),
        root.join("native/cec-certificates/v1"),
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
            kit: root.join("retained/original-kit.cec"),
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
    let phase = input["phase"].as_str().unwrap();
    // Independent expectations and original factor custody precede coordinator
    // startup. Mode 3 reconstructs only the existing selected owner's service
    // inventory; normal restore still owns genuine REBIND/FENCE and readiness.
    RestoreExpectations::decode(&pinned_private(&saved.expectations, 8 * 1024 * 1024)).unwrap();
    assert!(
        cec_wallet::wallet_recovery_package::parse_card(&pinned_private(&saved.card, 65536))
            .unwrap()
            == request.kit.trust
    );
    let imported_coordinator = SavedCoordinator::start(
        "p",
        kit_again(&request.kit),
        &expected,
        tail_worker(&input["coordinator"]),
        input["capture_label"].as_str().unwrap(),
        deadline,
    );
    let (staged, owner) = if phase == "restore" {
        assert!(
            !request.destination.exists(),
            "partial original restore needs explicit original-state reopening"
        );
        let missing = KitCheckRequest {
            trust: request.kit.trust.clone(),
            factor: RecoveryFactor::SoftwareRecoveryKitV1,
            kit: root.join("retained/missing-original-kit.cec"),
            worker: tail_worker(&input["archive"]),
            workspace: root.join("retained/check"),
        };
        assert!(!missing.kit.exists());
        assert!(
            SoftwareRecoveryKitV1::self_check_expected(&kit_again(&missing), &expected).is_err()
        );
        let mut crossed = expected;
        crossed.owner[0] ^= 1;
        assert!(
            SoftwareRecoveryKitV1::self_check_expected(&kit_again(&request.kit), &crossed).is_err()
        );
        let mut corrupt_card = pinned_private(&saved.card, 64 * 1024);
        corrupt_card[0] = 0xff;
        assert!(cec_wallet::wallet_recovery_package::parse_card(&corrupt_card).is_err());
        assert!(
            !request.destination.exists(),
            "bounded refusal made no destination/FENCE effect"
        );
        publish_private(
            &root.join("native/recovery-refusal-controls.json"),
            &serde_json::to_vec(&json!({"missing_private_material_refused":true,
                "altered_owner_refused":true,"corrupt_card_refused":true,"no_restore_effect":true}))
            .unwrap(),
        );
        let package_password = read_private(&root.join("retained/package-password"), 32);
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
            deadline,
        )
    } else {
        assert!(matches!(phase, "execute" | "query"));
        reopen_saved(
            &saved,
            &selected,
            &destination_password,
            &checker,
            &helpers,
            request,
            deadline,
        )
    };
    let report = owner.recovery_report().unwrap();
    assert!(report.disk_reopened && report.writer_generation > 0);
    let profile = NamProfileFiles::load(&root.join("native/profile")).unwrap();
    let authorization = tail_pin(&input["authorization"]);
    assert!(
        authorization.path == root.join("native/pndr-local-authorization.json")
            || authorization.path == root.join("native/pndr-local-authorization-current-01.json")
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
    let pin = tail_pin(&input["recent_pin"]);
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
    if phase == "restore" {
        required_provider_unavailable(&staged, &selected, &destination_password, deadline);
    }
    let mut wallet = if phase == "query" {
        let config = owner.configure_runtime(config).unwrap();
        let mut wallet = owner
            .open(credential(selected.slot, &destination_password))
            .unwrap();
        wallet
            .provision_chain_trust(genesis.clone(), &trust, deadline)
            .unwrap();
        let action = wallet
            .recovered_observation_preview(&config, genesis.clone(), false, deadline)
            .unwrap();
        let authorization = wallet
            .approve_recovered_start(credential(selected.slot, &destination_password), &action)
            .unwrap();
        wallet
            .start_recovered(action, &authorization, config, genesis, deadline)
            .unwrap();
        wallet
    } else {
        start_recovered(
            owner,
            selected.slot,
            &destination_password,
            config,
            genesis,
            &trust,
            deadline,
        )
    };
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
        serde_json::from_value(input["command"].clone()).unwrap()
    };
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
    if delivered {
        result.response = client.query_original(&original).unwrap();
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
    loop {
        assert!(
            Instant::now() < deadline,
            "same destination command remains unresolved; no implicit redelivery"
        );
        assert!(!matches!(result.response.status, ResponseStatus::Refused));
        if tail_complete(&input["completion"], &result.response) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
        result.response = client.query_original(&original).unwrap();
    }
    if phase == "restore" {
        let unknown: Value = serde_json::from_slice(&read_private(
            &root.join("retained/uncertain-original.json"),
            2 * 1024 * 1024,
        ))
        .unwrap();
        let data = result.response.staking.as_ref().unwrap();
        assert_eq!(data["schema"], "cec-dpos-retained-plan-v1");
        assert_eq!(data["freshness"], "retained");
        assert_eq!(data["audited"], true);
        assert_eq!(data["proof_started"], true);
        assert_eq!(data["plan"], unknown["plan"]);
        assert_eq!(data["transaction"], unknown["transaction"]);
        assert_eq!(data["candidate_sha256"], unknown["candidate_sha256"]);
        assert_eq!(data["submission_reply"], unknown["submission_reply"]);
        assert_eq!(data["submission_storage"]["original"], "archived");
        assert_eq!(data["submission_storage"]["continuation_result"], "absent");
        assert!(data["submission_continuation"].is_null());
        assert!(data["confirmed"].is_null());

        // LookupPlan owns original proof/submission identity, not preparation
        // fields. Ask the separate normal read-only owner consumer for the
        // retained Close terms and their complete private dependency checks.
        let close = cec_wallet::dpos_owner::Command::Close {
            fee: unknown["prepared"]["fee"].as_u64().unwrap(),
            claim: unknown["exit"]["exit_claim"].as_str().unwrap().to_owned(),
        };
        let preparation = retained_recovery_read(
            &client,
            TypedRuntimeCommand::Staking {
                operation: cec_wallet::dpos_owner::Command::LookupPreparation {
                    original: Box::new(close.clone()),
                },
            },
            "restore-preparation",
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
        assert!(prepared["included"].is_null());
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
