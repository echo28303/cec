//! Normal-library source-denied inactive destination recovery. No source-included application APIs,
//! helper, chain, provider, factor ceremony or financial actor is selected.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_wallet::{
    native_session::{LifecycleEvent, NativeWallet},
    protected_setup::{Credential, ProtectedSetup, Protection},
};
use sha2::Digest;
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
fn current() -> Credential<'static> {
    Credential::Password {
        slot: [2; 16],
        password: b"S03 ordinary encrypted custody",
    }
}
fn create(path: &Path, id: [u8; 32]) -> ProtectedSetup {
    let mut custody = ProtectedSetup::create(
        path,
        id,
        Protection::Password {
            slot: [2; 16],
            password: b"S03 ordinary encrypted custody",
        },
        [3; 32],
        [4; 32],
        "ordinary account",
    )
    .unwrap();
    custody.allocate_initial_catalog(current()).unwrap();
    custody
}
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, path: &Path, result: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                visit(root, &entry.path(), result);
            } else {
                assert!(entry.file_type().unwrap().is_file());
                result.insert(
                    entry.path().strip_prefix(root).unwrap().to_owned(),
                    fs::read(entry.path()).unwrap(),
                );
            }
        }
    }
    let mut result = BTreeMap::new();
    visit(root, root, &mut result);
    result
}
const MARKER: &str = "S05A_EXPLICIT_PERSONAL_PRIVATE_MARKER";
#[path = "support/saved_copy_fixture.rs"]
mod saved_copy_fixture;
#[test]
#[ignore = "explicit pinned offline crypto/scopes/corrected ND1; genuine source-denied destination path"]
fn genuine_saved_v3_source_denied_destination_and_cold_reopen() {
    use cec_disclosure::{
        account_view::{self as view, ImportExpectations, PinnedHelpers},
        bounded_worker::PinnedSealWorker,
    };
    use cec_wallet::{
        personal_records::{PersonalMutation, PersonalValue},
        pndr_recovery_kit::ArchiveWorkerPin,
        protected_setup::ImportedAccountApproval,
        selected_spending,
        wallet_recovery_package::{
            OfflineChecker,
            portable::{self, MethodDescriptor, MethodMaterial, PortablePlan},
        },
    };
    use saved_copy_fixture::{content, helper, nd1_helper};
    use zeroize::Zeroizing;

    let root = Scratch(PathBuf::from("/dev/shm").join(format!(
        "cec-s05a-library-{}-{}",
        std::process::id(),
        hex::encode(portable::random_package_id().unwrap())
    )));
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let (crypto, crypto_hash) = helper(
        &root.0,
        "CEC_S01_VIEW_CRYPTO",
        "crypto",
        "f848116a02e26c2f2862e3a3e9b95d25f1e75b5d9d9c289724c385234d8698c9",
    );
    let (scopes, scope_hash) = helper(
        &root.0,
        "CEC_S01_VIEW_SCOPES",
        "scopes",
        "35a7ad289a46d813b1ac43db55ec7486f9290166f42309f3eec48f25a119fc46",
    );
    let (fixture, fixture_hash) = nd1_helper(&root.0);
    let helpers = PinnedHelpers::pin(&crypto, crypto_hash, &scopes, scope_hash).unwrap();
    let worker = PinnedSealWorker::pin(&fixture, fixture_hash)
        .unwrap_or_else(|_| panic!("S03 ND1 helper pin refused"));
    let checker = OfflineChecker {
        worker: ArchiveWorkerPin {
            path: root.0.join("unused-archive-worker"),
            sha256: [0; 32],
        },
        workspace: root.0.clone(),
    };
    let directory = root.0.join("custody");
    let mut custody = create(&directory, [1; 32]);
    let recipient = custody.import_recipient(current()).unwrap();
    let viewing = content(&worker);
    let offered = view::preview(&viewing, &recipient).unwrap();
    let expected = ImportExpectations {
        owner: viewing.owner,
        context: viewing.context,
        content_digest: offered.content_digest,
    };
    let viewing_file = root.0.join("view.age");
    view::protect(&viewing, &recipient, &offered, &helpers)
        .unwrap()
        .save_new(&viewing_file)
        .unwrap();
    let context = viewing.context;
    let approval = ImportedAccountApproval {
        request_id: [14; 32],
        destination: custody.import_destination().unwrap(),
        recipient: selected_spending::recipient_digest(&recipient),
        identity: cec_wallet_catalog::ImportedIdentity {
            owner: viewing.owner,
            network: context.network,
            configuration: context.configuration,
            profile: context.profile,
            genesis: context.genesis,
        },
        origin: cec_wallet_catalog::ImportedOrigin::Viewing,
        authority_digest: expected.content_digest,
    };
    drop(
        custody
            .import_viewing_saved(
                current(),
                &viewing_file,
                &expected,
                &approval,
                &checker,
                &helpers,
            )
            .unwrap(),
    );
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    drop(wallet.open_personal_records(&session, current()).unwrap());
    let mut records = wallet.open_copy_records(&session, current()).unwrap();
    let personal = wallet.open_personal_records(&session, current()).unwrap();
    wallet
        .mutate_personal_records(
            &session,
            &personal,
            &PersonalMutation {
                request_id: [15; 32],
                record_id: [15; 32],
                expected_parent: None,
                value: Some(PersonalValue::Note {
                    account: None,
                    text: MARKER.into(),
                    categories: vec![],
                }),
            },
        )
        .unwrap();
    let updated = wallet
        .mutate_personal_records(
            &session,
            &personal,
            &PersonalMutation {
                request_id: [31; 32],
                record_id: [15; 32],
                expected_parent: Some(
                    wallet
                        .personal_records(&session, &personal)
                        .unwrap()
                        .records
                        .iter()
                        .find(|r| r.id == [15; 32])
                        .unwrap()
                        .revision,
                ),
                value: Some(PersonalValue::Note {
                    account: None,
                    text: MARKER.into(),
                    categories: vec![],
                }),
            },
        )
        .unwrap();
    let added = wallet
        .mutate_personal_records(
            &session,
            &personal,
            &PersonalMutation {
                request_id: [32; 32],
                record_id: [32; 32],
                expected_parent: None,
                value: Some(PersonalValue::Category {
                    name: "deleted personal category".into(),
                }),
            },
        )
        .unwrap();
    wallet
        .mutate_personal_records(
            &session,
            &personal,
            &PersonalMutation {
                request_id: [33; 32],
                record_id: [32; 32],
                expected_parent: Some(
                    added
                        .records
                        .iter()
                        .find(|r| r.id == [32; 32])
                        .unwrap()
                        .revision,
                ),
                value: None,
            },
        )
        .unwrap();
    assert!(updated.records.iter().any(|r| r.id == [15; 32]));
    let plan = PortablePlan::new(
        portable::random_package_id().unwrap(),
        vec![MethodDescriptor::password([3; 16]).unwrap()],
    )
    .unwrap();
    let saved = root.0.join("saved.cecrp");
    let action = wallet
        .prepare_composed_recovery(
            &session,
            current(),
            None,
            plan.clone(),
            &saved,
            &checker,
            &helpers,
        )
        .unwrap();
    let preview = action.recovery_preview().clone();
    let intended = action.intended_capture().clone();
    wallet
        .register_saved_copy(
            &session,
            &mut records,
            &action,
            [16; 32],
            [17; 32],
            "private saved copy label",
        )
        .unwrap();
    // Random per fixture: the destination-only executable has no embedded
    // package-opening credential and receives neither this file nor its bytes.
    let package_password = Zeroizing::new(portable::random_package_id().unwrap().to_vec());
    fs::write(root.0.join("package-credential"), &*package_password).unwrap();
    fs::set_permissions(
        root.0.join("package-credential"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let material = || MethodMaterial::Password {
        slot: [3; 16],
        password: package_password.clone(),
    };
    wallet
        .export_saved_copy_composed(
            &session,
            &mut records,
            [17; 32],
            action,
            current(),
            None,
            &checker,
            &helpers,
            |_, _, check| {
                check()?;
                Ok(vec![material()])
            },
        )
        .unwrap();
    let raw = fs::read(&saved).unwrap();
    let independent = cec_wallet::native_restore_staging::RestoreExpectations::new(
        plan,
        intended,
        preview.clone(),
        sha2::Sha256::digest(&raw).into(),
        raw.len() as u64,
    )
    .unwrap();
    wallet.close().unwrap();
    let trust = root.0.join("independently-retained");
    fs::DirBuilder::new().mode(0o700).create(&trust).unwrap();
    fs::write(trust.join("expectations"), independent.encode().unwrap()).unwrap();
    fs::set_permissions(
        trust.join("expectations"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    let destination = root.0.join("destination-parent");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&destination)
        .unwrap();
    sandbox(&root.0, &saved, &trust, &destination, false);
    let original = files(&destination);
    sandbox(&root.0, &saved, &trust, &destination, true);
    assert!(
        files(&destination) == original,
        "cold open/display changed destination state"
    );
    assert!(fs::read(&saved).unwrap().len() > 0);
    assert!(preview.personal.is_some());
}

fn sandbox(root: &Path, saved: &Path, trust: &Path, destination: &Path, cold: bool) {
    use std::{
        collections::BTreeSet,
        os::unix::process::CommandExt,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let executable = std::env::current_exe().unwrap();
    let mut libraries = BTreeSet::new();
    for path in [&executable, &root.join("crypto"), &root.join("scopes")] {
        let output = Command::new("/usr/bin/ldd")
            .env_clear()
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success());
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(!text.contains("not found"));
        libraries.extend(
            text.split_whitespace()
                .filter(|p| p.starts_with('/'))
                .map(str::to_owned),
        );
    }
    let mut command = Command::new("/usr/bin/bwrap");
    command
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .args([
            "--die-with-parent",
            "--new-session",
            "--unshare-all",
            "--clearenv",
            "--tmpfs",
            "/",
            "--perms",
            "0700",
            "--dir",
            "/runtime",
            "--perms",
            "0700",
            "--dir",
            "/scratch",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--ro-bind",
        ])
        .arg(&executable)
        .arg("/runtime/test");
    for library in libraries {
        command
            .arg("--ro-bind")
            .arg(fs::canonicalize(&library).unwrap())
            .arg(library);
    }
    for (source, target) in [
        (root.join("crypto"), "/runtime/crypto"),
        (root.join("scopes"), "/runtime/scopes"),
    ] {
        command.arg("--ro-bind").arg(source).arg(target);
    }
    command.arg("--bind").arg(destination).arg("/destination");
    if !cold {
        command
            .args(["--perms", "0700", "--dir", "/input", "--ro-bind"])
            .arg(saved)
            .arg("/input/package");
        command
            .arg("--ro-bind")
            .arg(root.join("package-credential"))
            .arg("/input/credential");
        command.args(["--ro-bind"]).arg(trust).arg("/trust");
    }
    command.args([
        "--chdir",
        "/scratch",
        "--",
        "/runtime/test",
        if cold {
            "destination_only_cold_child"
        } else {
            "source_denied_restore_child"
        },
        "--ignored",
        "--exact",
        "--test-threads=1",
    ]);
    unsafe {
        command.pre_exec(|| {
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("S05A_SANDBOX_TIMEOUT")
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let output = child.wait_with_output().unwrap();
    if !status.success() {
        for (suffix, bytes) in [
            ("stdout", output.stdout.as_slice()),
            ("stderr", output.stderr.as_slice()),
        ] {
            let path = root.join(format!(
                "s05a-{}-{suffix}",
                if cold { "cold" } else { "create" }
            ));
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    assert!(status.success(), "S05A_SOURCE_DENIED_CHILD_FAILED");
    assert!(
        output
            .stdout
            .windows(b"1 passed; 0 failed".len())
            .any(|v| v == b"1 passed; 0 failed")
    );
}
fn child_helpers() -> (
    cec_wallet::wallet_recovery_package::OfflineChecker,
    cec_disclosure::account_view::PinnedHelpers,
) {
    let digest = |s: &str| hex::decode(s).unwrap().try_into().unwrap();
    let helpers = cec_disclosure::account_view::PinnedHelpers::pin(
        Path::new("/runtime/crypto"),
        digest("f848116a02e26c2f2862e3a3e9b95d25f1e75b5d9d9c289724c385234d8698c9"),
        Path::new("/runtime/scopes"),
        digest("35a7ad289a46d813b1ac43db55ec7486f9290166f42309f3eec48f25a119fc46"),
    )
    .unwrap();
    let checker = cec_wallet::wallet_recovery_package::OfflineChecker {
        worker: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin {
            path: PathBuf::from("/runtime/unused"),
            sha256: [0; 32],
        },
        workspace: PathBuf::from("/scratch"),
    };
    (checker, helpers)
}

fn destination_credential() -> Credential<'static> {
    Credential::Password {
        slot: [7; 16],
        password: b"S05A independent destination protection",
    }
}
#[test]
#[ignore = "only source-denied parent sandbox"]
fn source_denied_restore_child() {
    use cec_wallet::{
        native_restore_staging::{RestoreExpectations, RestoreOpening},
        wallet_recovery_package::portable::MethodMaterial,
    };
    use zeroize::Zeroizing;
    assert!(!Path::new("/media").exists() && !Path::new("/home").exists());
    let (checker, helpers) = child_helpers();
    let expected_raw = fs::read("/trust/expectations").unwrap();
    let expected = || RestoreExpectations::decode(&expected_raw).unwrap();
    let package = || MethodMaterial::Password {
        slot: [3; 16],
        password: Zeroizing::new(fs::read("/input/credential").unwrap()),
    };
    let target = Path::new("/destination/custody");
    let opening = || RestoreOpening::begin(target, [70; 32], [71; 32]).unwrap();
    let revoked = opening();
    revoked
        .lifecycle_handle()
        .notify(LifecycleEvent::ManualLock)
        .unwrap();
    assert!(
        revoked
            .prepare_saved(
                Path::new("/input/package"),
                expected(),
                package(),
                &checker,
                &helpers
            )
            .is_err()
    );
    assert!(!target.exists());
    // Wrong purpose and independently crossed expected ciphertext refuse before destination effects.
    let mut crossed: serde_json::Value = serde_json::from_slice(&expected_raw).unwrap();
    crossed["purpose"] = serde_json::json!("Add device");
    assert!(RestoreExpectations::decode(&serde_json::to_vec(&crossed).unwrap()).is_err());
    let mut wrong_version: serde_json::Value = serde_json::from_slice(&expected_raw).unwrap();
    wrong_version["version"] = serde_json::json!(2);
    assert!(RestoreExpectations::decode(&serde_json::to_vec(&wrong_version).unwrap()).is_err());
    let mut outside_bound: serde_json::Value = serde_json::from_slice(&expected_raw).unwrap();
    outside_bound["ciphertext_len"] =
        serde_json::json!(cec_wallet::wallet_recovery_package::MAX_CIPHERTEXT as u64 + 1);
    assert!(RestoreExpectations::decode(&serde_json::to_vec(&outside_bound).unwrap()).is_err());
    crossed = serde_json::from_slice(&expected_raw).unwrap();
    let old_digest_byte = crossed["ciphertext_digest"][0].as_u64().unwrap();
    crossed["ciphertext_digest"][0] = serde_json::json!(old_digest_byte ^ 1);
    let cross = RestoreExpectations::decode(&serde_json::to_vec(&crossed).unwrap()).unwrap();
    assert!(
        opening()
            .prepare_saved(
                Path::new("/input/package"),
                cross,
                package(),
                &checker,
                &helpers
            )
            .is_err()
    );
    assert!(!target.exists());
    let mut crossed_context: serde_json::Value = serde_json::from_slice(&expected_raw).unwrap();
    let old_context_byte = crossed_context["intended"]["current"]["root_binding"][0]
        .as_u64()
        .unwrap();
    crossed_context["intended"]["current"]["root_binding"][0] =
        serde_json::json!(old_context_byte ^ 1);
    let crossed_expected =
        RestoreExpectations::decode(&serde_json::to_vec(&crossed_context).unwrap()).unwrap();
    assert!(
        opening()
            .prepare_saved(
                Path::new("/input/package"),
                crossed_expected,
                package(),
                &checker,
                &helpers
            )
            .is_err()
    );
    let mut truncated = fs::read("/input/package").unwrap();
    truncated.pop();
    fs::write("/scratch/truncated", &truncated).unwrap();
    fs::set_permissions("/scratch/truncated", fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        opening()
            .prepare_saved(
                Path::new("/scratch/truncated"),
                expected(),
                package(),
                &checker,
                &helpers
            )
            .is_err()
    );
    assert!(!target.exists());
    let inspect = |id: u8, operation: u8| {
        RestoreOpening::begin_inspection([id; 32], [operation; 32])
            .unwrap()
            .with_context([[1; 32], [2; 32], [3; 32], [4; 32]])
            .unwrap()
            .prepare_saved(
                Path::new("/input/package"),
                expected(),
                package(),
                &checker,
                &helpers,
            )
            .unwrap()
    };
    let blank_target = Path::new("/destination/blank-password");
    let mut blank = inspect(60, 61);
    blank.select_destination(blank_target).unwrap();
    assert!(matches!(
        blank.confirm_password([7; 16], b""),
        Err(cec_wallet::WalletError::Limit)
    ));
    assert!(!blank_target.exists());
    let refilled_parent = Path::new("/destination/refilled-parent");
    let prior_parent = Path::new("/destination/prior-parent");
    let forwarded_target = refilled_parent.join("fresh-target");
    let make_private = |path: &Path| fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    make_private(refilled_parent);
    let mut stale_parent = inspect(62, 63);
    stale_parent.select_destination(&forwarded_target).unwrap();
    fs::rename(refilled_parent, prior_parent).unwrap();
    make_private(refilled_parent);
    assert!(
        stale_parent
            .confirm_password([7; 16], b"S05A independent destination protection")
            .is_err()
    );
    assert!(!forwarded_target.exists());
    assert!(!prior_parent.join("fresh-target").exists());
    fs::remove_dir(refilled_parent).unwrap();
    fs::remove_dir(prior_parent).unwrap();
    let mut preview = inspect(70, 71);
    let inspected = preview.captured_rows().unwrap();
    assert!(preview.inspect_scope().unwrap().personal.is_some());
    assert!(preview.native_consent([7; 16]).is_err());
    assert!(!target.exists());
    let broken_link = Path::new("/destination/reserved-link");
    std::os::unix::fs::symlink("/absent", broken_link).unwrap();
    assert!(preview.select_destination(broken_link).is_err());
    fs::remove_file(broken_link).unwrap();
    preview.select_destination(target).unwrap();
    let consent = preview.native_consent([7; 16]).unwrap();
    assert_eq!(consent.destination, target);
    assert!(consent.capture.personal.is_some());
    let mut staged = preview
        .confirm_password([7; 16], b"S05A independent destination protection")
        .unwrap();
    assert_eq!(staged.progress().unwrap().rows, inspected);
    assert_eq!(staged.source_identity().unwrap().operation, [71; 32]);
    verify_capture(&staged);
    assert!(
        opening()
            .prepare_saved(
                Path::new("/input/package"),
                expected(),
                package(),
                &checker,
                &helpers
            )
            .unwrap()
            .confirm_password([7; 16], b"S05A independent destination protection")
            .is_err()
    );
    staged
        .declare_possible_exposure([73; 32], destination_credential())
        .unwrap();
    use cec_wallet::native_restore_staging::LocalAcquisitionState;
    let local_input = Path::new("/scratch/authorized-local-package");
    let exact_saved = fs::read("/input/package").unwrap();
    fs::write(local_input, &exact_saved).unwrap();
    fs::set_permissions(local_input, fs::Permissions::from_mode(0o600)).unwrap();
    staged
        .recheck_saved(
            [74; 32],
            destination_credential(),
            local_input,
            &expected(),
            package(),
            &checker,
            &helpers,
        )
        .unwrap();
    assert_eq!(
        staged.progress().unwrap().local_acquisition,
        LocalAcquisitionState::Authenticated
    );
    let prior = staged.progress().unwrap();
    fs::remove_file(local_input).unwrap();
    assert!(
        staged
            .recheck_saved(
                [75; 32],
                destination_credential(),
                local_input,
                &expected(),
                package(),
                &checker,
                &helpers
            )
            .is_err()
    );
    let unavailable = staged.progress().unwrap();
    assert_eq!(unavailable.rows, prior.rows);
    assert_eq!(
        unavailable.local_acquisition,
        LocalAcquisitionState::Unavailable
    );
    assert!(unavailable.retry_eligible);
    assert_eq!(
        unavailable.exposure,
        cec_wallet::native_restore_staging::ExposureState::UserDeclaredPossible
    );
    verify_capture(&staged);
    // One bounded explicit retry of the unchanged authorized local bytes succeeds.
    fs::write(local_input, &exact_saved).unwrap();
    fs::set_permissions(local_input, fs::Permissions::from_mode(0o600)).unwrap();
    staged
        .recheck_saved(
            [76; 32],
            destination_credential(),
            local_input,
            &expected(),
            package(),
            &checker,
            &helpers,
        )
        .unwrap();
    assert_eq!(
        staged.progress().unwrap().local_acquisition,
        LocalAcquisitionState::Authenticated
    );
    fs::remove_file(local_input).unwrap();
    assert!(
        staged
            .recheck_saved(
                [77; 32],
                destination_credential(),
                local_input,
                &expected(),
                package(),
                &checker,
                &helpers
            )
            .is_err()
    );
    staged
        .set_paused([72; 32], destination_credential(), true)
        .unwrap();
    assert!(staged.progress().unwrap().paused);
    assert!(!staged.progress().unwrap().retry_eligible);
    let before_pause_refusal = files(Path::new("/destination"));
    assert!(
        staged
            .recheck_saved(
                [78; 32],
                destination_credential(),
                local_input,
                &expected(),
                package(),
                &checker,
                &helpers
            )
            .is_err()
    );
    assert!(files(Path::new("/destination")) == before_pause_refusal);
    let before = files(Path::new("/destination"));
    for _ in 0..3 {
        verify_capture(&staged);
    }
    assert!(files(Path::new("/destination")) == before);
    // Revocation conceals both generic and deliberately private views immediately.
    staged
        .lifecycle_handle()
        .notify(LifecycleEvent::ManualLock)
        .unwrap();
    assert!(staged.progress().is_err());
    assert!(staged.personal_records().is_err());
    assert!(staged.source_identity().is_err());
    assert!(files(Path::new("/destination")) == before);
}
fn verify_capture(staged: &cec_wallet::native_restore_staging::StagedRestore) {
    let captured = staged.captured_catalog().unwrap();
    assert_eq!(captured.accounts.len(), 1);
    assert_eq!(captured.accounts[0].label, "ordinary account");
    assert_eq!(captured.accounts[0].account_index, 0);
    assert!(!captured.accounts[0].archived);
    assert_eq!(captured.imported_viewing, 1);
    assert_eq!(captured.imported_spending, 0);
    let progress = staged.progress().unwrap();
    assert!(progress.activation_pending);
    assert!(!progress.current_catalog_established);
    assert!(!progress.later_inventory_known);
    assert!(!progress.pending_obligations_established);
    assert_eq!(progress.rows.len(), 2);
    use cec_wallet::native_restore_staging::{RestoreMaterial, RestoreOrigin};
    assert!(
        progress
            .rows
            .iter()
            .any(|r| r.origin == RestoreOrigin::Derived && r.material == RestoreMaterial::Missing)
    );
    assert!(
        progress
            .rows
            .iter()
            .any(|r| r.origin == RestoreOrigin::ImportedViewing
                && r.material == RestoreMaterial::Included)
    );
    assert!(
        progress
            .rows
            .iter()
            .all(|r| !r.shared_current_dependencies_established)
    );
    assert!(progress.rows.iter().all(|row| !row.financially_usable));
    let safe = serde_json::to_string(&progress).unwrap();
    for forbidden in [
        MARKER,
        "/destination",
        "ciphertext_digest",
        "root_binding",
        "receipt",
        "bearer",
    ] {
        assert!(!safe.contains(forbidden));
    }
    let records = staged.personal_records().unwrap();
    assert!(records.records.iter().any(|r|matches!(&r.value,Some(cec_wallet::native_session::PersonalValueView::Note{text,..}) if text==MARKER)));
    assert!(records.records.iter().any(|r| r.value.is_none()));
    assert_eq!(records.summary.generation, 4);
    assert_eq!(records.summary.tombstones, 1);
    assert!(!format!("{staged:?} {progress:?} {records:?}").contains(MARKER));
}
#[test]
#[ignore = "only fresh destination-only parent sandbox"]
fn destination_only_cold_child() {
    use cec_wallet::native_restore_staging::RestoreOpening;
    assert!(!Path::new("/media").exists() && !Path::new("/home").exists());
    assert!(!Path::new("/input").exists() && !Path::new("/trust").exists());
    let (checker, helpers) = child_helpers();
    let target = Path::new("/destination/custody");
    let opening = |op| RestoreOpening::begin(target, [70; 32], op).unwrap();
    assert!(
        opening([71; 32])
            .open_password([7; 16], b"incorrect", &checker, &helpers)
            .is_err()
    );
    assert!(
        opening([99; 32])
            .open_password(
                [7; 16],
                b"S05A independent destination protection",
                &checker,
                &helpers
            )
            .is_err()
    );
    let (selected, slot) = RestoreOpening::begin_existing(target).unwrap();
    assert_eq!(slot, [7; 16]);
    assert!(selected.require_original_operation([99; 32]).is_err());
    assert!(
        selected
            .with_context([[9; 32], [2; 32], [3; 32], [4; 32]])
            .unwrap()
            .open_password(
                slot,
                b"S05A independent destination protection",
                &checker,
                &helpers,
            )
            .is_err()
    );
    let (selected, slot) = RestoreOpening::begin_existing(target).unwrap();
    selected.require_original_operation([71; 32]).unwrap();
    let staged = selected
        .with_context([[1; 32], [2; 32], [3; 32], [4; 32]])
        .unwrap()
        .open_password(
            slot,
            b"S05A independent destination protection",
            &checker,
            &helpers,
        )
        .unwrap();
    verify_capture(&staged);
    assert_eq!(staged.source_identity().unwrap().operation, [71; 32]);
    assert!(staged.progress().unwrap().paused);
    let safe = serde_json::to_string(&staged.progress().unwrap()).unwrap();
    assert!(safe.contains("UserDeclaredPossible"));
    assert_eq!(
        staged.progress().unwrap().local_acquisition,
        cec_wallet::native_restore_staging::LocalAcquisitionState::Unavailable
    );
    assert!(!staged.progress().unwrap().retry_eligible);
    let before = files(Path::new("/destination"));
    for _ in 0..3 {
        verify_capture(&staged);
    }
    assert!(files(Path::new("/destination")) == before);
    // Initialized missing selected state is a refusal, never a new empty job.
    drop(staged);
    assert!(
        NativeWallet::begin_open(target, [70; 32])
            .unwrap()
            .open_methods(destination_credential())
            .is_err()
    );
    assert!(files(Path::new("/destination")) == before);
    let moved = Path::new("/destination/substituted");
    fs::rename(target, moved).unwrap();
    assert!(
        RestoreOpening::begin(moved, [70; 32], [71; 32])
            .unwrap()
            .open_password(
                [7; 16],
                b"S05A independent destination protection",
                &checker,
                &helpers
            )
            .is_err()
    );
    fs::rename(moved, target).unwrap();
    assert!(files(Path::new("/destination")) == before);
    let current = target.join("vault-v1/CURRENT");
    let held = target.join("vault-v1/held-CURRENT");
    fs::rename(&current, &held).unwrap();
    assert!(
        opening([71; 32])
            .open_password(
                [7; 16],
                b"S05A independent destination protection",
                &checker,
                &helpers
            )
            .is_err()
    );
    fs::rename(&held, &current).unwrap();
    let body = target.join("restore-v3-captured");
    let old = fs::read(&body).unwrap();
    let mut corrupt = old.clone();
    corrupt[0] ^= 1;
    fs::write(&body, &corrupt).unwrap();
    assert!(
        opening([71; 32])
            .open_password(
                [7; 16],
                b"S05A independent destination protection",
                &checker,
                &helpers
            )
            .is_err()
    );
    fs::write(&body, &old).unwrap();
    assert!(files(Path::new("/destination")) == before);
}

// Ordinary-library consumer coverage for the supported S05B host path. These
// bodies are type-checked against the linked library, without source inclusion
// or cfg(test) access to its private adapters. The test below takes function
// items only: it performs no recovery, network, signing or financial work.
fn public_s05b_catalog_promotion(
    staged: &cec_wallet::native_restore_staging::StagedRestore,
    companion: &Path,
    identity: &age::x25519::Identity,
    endpoints: [PathBuf; 2],
) -> cec_wallet::Result<(
    cec_wallet::native_catalog::NativeCatalog,
    cec_wallet::native_session::Session,
)> {
    let opening: cec_wallet::native_catalog::CatalogOpening =
        cec_wallet::native_catalog::NativeCatalog::begin_opening();
    let (mut catalog, session) = opening.begin_staged_recovery(
        staged,
        companion,
        identity,
        endpoints,
        destination_credential(),
    )?;
    let action = catalog.preview_recovery(&session)?;
    catalog.recover(&session, action, destination_credential(), false)?;
    Ok((catalog, session))
}

fn public_s05b_catalog_cold_open(
    staged: &cec_wallet::native_restore_staging::StagedRestore,
    endpoints: [PathBuf; 2],
) -> cec_wallet::Result<cec_core::pndr_catalog_authority::Current> {
    let (catalog, session) = cec_wallet::native_catalog::NativeCatalog::begin_opening()
        .open_staged_catalog(staged, destination_credential(), endpoints)?;
    catalog.current_snapshot(&session)
}

fn public_s05b_owner_restore_preview(
    staged: &cec_wallet::native_restore_staging::StagedRestore,
    path: cec_wallet_keys::DerivationPath,
    checker: &cec_wallet::wallet_recovery_package::OfflineChecker,
    helpers: &cec_disclosure::account_view::PinnedHelpers,
    current: cec_core::pndr_catalog_authority::Current,
    endpoints: [PathBuf; 2],
    operation: [u8; 32],
    request: cec_wallet::pndr_owner_restore::OwnerRestoreRequest,
) -> cec_wallet::Result<cec_wallet::native_catalog::MasterOwnerRestore> {
    cec_wallet::native_catalog::NativeCatalog::begin_opening().preview_staged_owner_restore(
        staged,
        destination_credential(),
        path,
        checker,
        helpers,
        current,
        endpoints,
        operation,
        request,
    )
}

fn public_s05b_recovered_owner_start(
    mut action: cec_wallet::native_catalog::MasterOwnerRestore,
    config: cec_wallet::pndr_owner_runtime::OwnerRuntimeConfig,
    genesis: std::sync::Arc<cec_abci::genesis::ApplicationGenesis>,
    deadline: std::time::Instant,
) -> cec_wallet::Result<cec_wallet::native_catalog::RecoveredMasterWallet> {
    let owner: cec_wallet::native_catalog::RecoveredMasterOwner =
        action.restore(destination_credential())?;
    let _report = owner.recovery_report()?;
    let config = owner.configure_runtime(config)?;
    let mut wallet = owner.open(destination_credential())?;
    let config = wallet.configure_runtime(config)?;
    let start: cec_wallet::native_catalog::MasterStart =
        wallet.recovered_start_preview(&config, genesis.clone(), false, deadline)?;
    let _policy: cec_wallet::native_session::RecoveredPolicy =
        wallet.recovered_start_policy(&start)?;
    let authorization = wallet.approve_recovered_start(destination_credential(), &start)?;
    wallet.start_recovered(start, &authorization, config, genesis, deadline)?;
    Ok(wallet)
}

#[test]
fn ordinary_library_exposes_supported_s05b_host_path() {
    let _promotion = public_s05b_catalog_promotion;
    let _cold_open = public_s05b_catalog_cold_open;
    let _owner_preview = public_s05b_owner_restore_preview;
    let _recovered_start = public_s05b_recovered_owner_start;
}
