//! Fresh view-only cryptographic fixture. No chain, actor, financial proof,
//! provider registration, restoration or retained campaign input is exercised.
use super::*;
use crate::{
    native_session::{
        CopyCheckState, MaterialState, NativeWallet, RecoveryEvidence, RecoveryOrigin,
    },
    personal_records::{PersonalAccount, PersonalMutation, PersonalValue},
    pndr_recovery_kit::ArchiveWorkerPin,
    selected_spending,
    wallet_recovery_package::{
        OfflineChecker,
        portable::{self, MethodDescriptor, MethodMaterial, PortablePlan},
    },
};
use cec_disclosure::{
    account_view::{self as view, ImportExpectations, PinnedHelpers},
    bounded_worker::PinnedSealWorker,
};
use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    os::unix::process::CommandExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    time::{Duration, Instant},
};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
// Exact earlier disposable custody checkpoint, used only after replacing it at
// its original authenticated native path. This is not a cold-master restore.
fn checkpoint(source: &Path, destination: &Path) {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(destination)
        .unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        let kind = entry.file_type().unwrap();
        if kind.is_dir() {
            checkpoint(&entry.path(), &target);
        } else {
            assert!(kind.is_file());
            fs::copy(entry.path(), &target).unwrap();
            fs::set_permissions(target, fs::metadata(entry.path()).unwrap().permissions()).unwrap();
        }
    }
}
fn current() -> Credential<'static> {
    Credential::Password {
        slot: [2; 16],
        password: b"S01 disposable view custody",
    }
}
fn opening() -> MethodMaterial {
    MethodMaterial::Password {
        slot: [3; 16],
        password: Zeroizing::new(b"S01 disposable recovery".to_vec()),
    }
}
// Share only test input builders with ordinary-library integration; no
// application implementation is source-included by that integration target.
#[path = "../tests/support/saved_copy_fixture.rs"]
mod saved_copy_fixture;
use saved_copy_fixture::{content, helper, nd1_helper};

const PRIVATE_MARKER: &str = "S02_PRIVATE_PERSONAL_RECORD_MARKER";

// Retained independently by the source caller, not read back from the incoming
// package. These are expectation/approval codecs used by actual native callers.
fn source_unavailable_open(
    root: &Path,
    saved: &Path,
    plan: &PortablePlan,
    intended: &crate::wallet_recovery_package::IntendedCapture,
    preview: &crate::wallet_recovery_package::RecoveryPreview,
) {
    use crate::wallet_recovery_package::records::{ApprovalRecord, IntendedRecord};
    let input = root.join("independent-input");
    fs::DirBuilder::new().mode(0o700).create(&input).unwrap();
    fs::write(input.join("plan"), plan.encode()).unwrap();
    fs::write(
        input.join("intended"),
        serde_json::to_vec(&IntendedRecord::new(intended)).unwrap(),
    )
    .unwrap();
    fs::write(
        input.join("approval"),
        serde_json::to_vec(&ApprovalRecord::new(preview)).unwrap(),
    )
    .unwrap();
    let executable = std::env::current_exe().unwrap();
    let mut libraries = BTreeSet::new();
    for path in [&executable, &root.join("crypto"), &root.join("scopes")] {
        let output = Command::new("/usr/bin/ldd")
            .env_clear()
            .arg(path)
            .output()
            .unwrap();
        assert!(output.status.success(), "S02_SANDBOX_LDD");
        let dependencies = String::from_utf8(output.stdout).unwrap();
        assert!(
            !dependencies.contains("not found"),
            "S02_SANDBOX_DEPENDENCY"
        );
        libraries.extend(
            dependencies
                .split_whitespace()
                .filter(|part| part.starts_with('/'))
                .map(str::to_owned),
        );
    }
    // Same empty-root, exact-file mount pattern as the existing protected
    // authority-store isolation test. Source custody/record files never mount.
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
            "/input",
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
        (saved.to_path_buf(), "/input/saved.cecrp"),
        (input.join("plan"), "/input/plan"),
        (input.join("intended"), "/input/intended"),
        (input.join("approval"), "/input/approval"),
    ] {
        command.arg("--ro-bind").arg(source).arg(target);
    }
    command.args([
        "--chdir",
        "/scratch",
        "--",
        "/runtime/test",
        "protected_setup::recovery_inventory::tests::source_unavailable_personal_snapshot_child",
        "--ignored",
        "--exact",
        "--test-threads=1",
    ]);
    unsafe {
        command.pre_exec(|| {
            // No inherited source descriptor can bypass the mount boundary.
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(90);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("S02_SANDBOX_TIMEOUT");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    let output = child.wait_with_output().unwrap();
    if !status.success() {
        let diagnostics = root.join("source-unavailable-private-stderr");
        fs::write(&diagnostics, &output.stderr).unwrap();
        fs::set_permissions(diagnostics, fs::Permissions::from_mode(0o600)).unwrap();
        let diagnostics = root.join("source-unavailable-private-stdout");
        fs::write(&diagnostics, &output.stdout).unwrap();
        fs::set_permissions(diagnostics, fs::Permissions::from_mode(0o600)).unwrap();
    }
    assert!(status.success(), "S02_SOURCE_UNAVAILABLE_OPEN_FAILED");
    assert!(
        output
            .stdout
            .windows(b"1 passed; 0 failed".len())
            .any(|v| v == b"1 passed; 0 failed")
    );
}

#[test]
#[ignore = "child of the genuine S02 saved-file source-unavailable fixture only"]
fn source_unavailable_personal_snapshot_child() {
    use crate::wallet_recovery_package::records::{ApprovalRecord, IntendedRecord};
    assert!(!Path::new("/media").exists() && !Path::new("/home").exists());
    assert_eq!(fs::read_dir("/input").unwrap().count(), 4);
    let plan = PortablePlan::decode(&fs::read("/input/plan").unwrap()).unwrap();
    let intended = serde_json::from_slice::<IntendedRecord>(&fs::read("/input/intended").unwrap())
        .unwrap()
        .intended()
        .unwrap();
    let preview = serde_json::from_slice::<ApprovalRecord>(&fs::read("/input/approval").unwrap())
        .unwrap()
        .approval()
        .unwrap();
    let helpers = PinnedHelpers::pin(
        Path::new("/runtime/crypto"),
        hex::decode("f848116a02e26c2f2862e3a3e9b95d25f1e75b5d9d9c289724c385234d8698c9")
            .unwrap()
            .try_into()
            .unwrap(),
        Path::new("/runtime/scopes"),
        hex::decode("35a7ad289a46d813b1ac43db55ec7486f9290166f42309f3eec48f25a119fc46")
            .unwrap()
            .try_into()
            .unwrap(),
    )
    .unwrap();
    let checker = OfflineChecker {
        worker: ArchiveWorkerPin {
            path: PathBuf::from("/runtime/unused"),
            sha256: [0; 32],
        },
        workspace: PathBuf::from("/scratch"),
    };
    let package = portable::import_file_with_imports(
        Path::new("/input/saved.cecrp"),
        &plan,
        opening(),
        &intended,
        &preview,
        &checker,
        &helpers,
    )
    .unwrap();
    assert_eq!(package.status(), "INACTIVE_IMPORT");
    assert!(package.inventory_saved_file_verified());
    // The isolated child asserts the same opaque owning saved-file evidence
    // consumed by native copy bookkeeping. Its exit status is test evidence,
    // never a receipt transferred to the source wallet.
    let saved = package.saved_file_verification().unwrap();
    saved
        .verify_location(Path::new("/input/saved.cecrp"))
        .unwrap();
    assert_eq!(saved.body_version(), 3);
    assert_eq!(saved.package_id(), plan.package_id());
    assert_eq!(saved.ciphertext_digest(), package.ciphertext_digest());
    assert_eq!(
        saved.ciphertext_len(),
        fs::metadata("/input/saved.cecrp").unwrap().len()
    );
    assert_eq!(
        saved.exercised_method(),
        crate::native_session::OpeningMethod::Password
    );
    assert_eq!(saved.exercised_slot(), [3; 16]);
    assert_eq!(saved.enrolled_methods().len(), 1);
    assert!(saved.verified_at_unix_ms() > 0);
    assert!(saved.verify_location(Path::new("/input/plan")).is_err());
    let snapshot = package.verified_personal_snapshot().unwrap();
    let records = snapshot.records();
    assert!(records.iter().any(
        |r| matches!(&r.value, Some(PersonalValue::Note {text,..}) if text == PRIVATE_MARKER)
    ));
    assert!(records.iter().any(|r| r.value.is_none()));
    assert_eq!(
        package.summary().personal.as_ref().unwrap().snapshot,
        snapshot.summary()
    );
}

#[test]
#[ignore = "explicit compatible public S01 helper selection; finite view-only package validation"]
fn genuine_saved_viewing_package_projects_owning_validation() {
    let root = Scratch(PathBuf::from("/dev/shm").join(format!(
        "cec-s01-viewing-{}-{}",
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
    let (scope, scope_hash) = helper(
        &root.0,
        "CEC_S01_VIEW_SCOPES",
        "scopes",
        "35a7ad289a46d813b1ac43db55ec7486f9290166f42309f3eec48f25a119fc46",
    );
    let (fixture, fixture_hash) = nd1_helper(&root.0);
    let helpers = PinnedHelpers::pin(&crypto, crypto_hash, &scope, scope_hash).unwrap();
    let fixture = PinnedSealWorker::pin(&fixture, fixture_hash)
        .unwrap_or_else(|error| panic!("S01 ND1 pin refused: {:?}", error.kind()));
    let checker = OfflineChecker {
        worker: ArchiveWorkerPin {
            path: root.0.join("unused-archive-worker"),
            sha256: [0; 32],
        },
        workspace: root.0.clone(),
    };
    let directory = root.0.join("custody");
    let mut custody = ProtectedSetup::create(
        &directory,
        [11; 32],
        Protection::Password {
            slot: [2; 16],
            password: b"S01 disposable view custody",
        },
        [12; 32],
        [13; 32],
        "uncovered derived account",
    )
    .unwrap();
    custody.allocate_initial_catalog(current()).unwrap();
    let recipient = custody.import_recipient(current()).unwrap();
    let content = content(&fixture);
    // Genuine SelectedViewing source grammar is closed and root-free. Adding
    // the new wallet-wide record bytes is refused by its owning wire decoder.
    let viewing_raw = cec_disclosure::account_view_wire::encode(&content).unwrap();
    assert!(
        !viewing_raw
            .windows(PRIVATE_MARKER.len())
            .any(|v| v == PRIVATE_MARKER.as_bytes())
    );
    let mut extended_viewing = viewing_raw.to_vec();
    extended_viewing.extend(PRIVATE_MARKER.as_bytes());
    assert!(cec_disclosure::account_view_wire::decode(&extended_viewing).is_err());
    let offered = view::preview(&content, &recipient).unwrap();
    let expected = ImportExpectations {
        owner: content.owner,
        context: content.context,
        content_digest: offered.content_digest,
    };
    let view_file = root.0.join("view.age");
    view::protect(&content, &recipient, &offered, &helpers)
        .unwrap()
        .save_new(&view_file)
        .unwrap();
    let c = content.context;
    let approval = ImportedAccountApproval {
        request_id: [14; 32],
        destination: custody.import_destination().unwrap(),
        recipient: selected_spending::recipient_digest(&recipient),
        identity: cec_wallet_catalog::ImportedIdentity {
            owner: content.owner,
            network: c.network,
            configuration: c.configuration,
            profile: c.profile,
            genesis: c.genesis,
        },
        origin: cec_wallet_catalog::ImportedOrigin::Viewing,
        authority_digest: expected.content_digest,
    };
    let mut wrong = expected;
    wrong.context.network[0] ^= 1;
    assert!(
        custody
            .import_viewing_saved(current(), &view_file, &wrong, &approval, &checker, &helpers)
            .is_err()
    );
    let imported = custody
        .import_viewing_saved(
            current(),
            &view_file,
            &expected,
            &approval,
            &checker,
            &helpers,
        )
        .unwrap();
    assert!(imported.receipt().command.metadata.identity == approval.identity);
    let imported_receipt = imported.receipt().clone();
    drop(imported);
    drop(custody);
    let earlier = root.0.join("earlier-custody");
    checkpoint(&directory, &earlier);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, [11; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    // Initialize both protected collections before retaining live handles;
    // each first initialization advances the authenticated custody generation.
    drop(wallet.open_personal_records(&session, current()).unwrap());
    let mut copies = wallet.open_copy_records(&session, current()).unwrap();
    let personal = wallet.open_personal_records(&session, current()).unwrap();
    let note = PersonalMutation {
        request_id: [41; 32],
        record_id: [41; 32],
        expected_parent: None,
        value: Some(PersonalValue::Note {
            account: None,
            text: PRIVATE_MARKER.into(),
            categories: vec![],
        }),
    };
    let first = wallet
        .mutate_personal_records(&session, &personal, &note)
        .unwrap();
    let category = PersonalMutation {
        request_id: [42; 32],
        record_id: [42; 32],
        expected_parent: None,
        value: Some(PersonalValue::Category {
            name: "private tombstone".into(),
        }),
    };
    let added = wallet
        .mutate_personal_records(&session, &personal, &category)
        .unwrap();
    let category_head = added
        .records
        .iter()
        .find(|r| r.id == [42; 32])
        .unwrap()
        .revision;
    wallet
        .mutate_personal_records(
            &session,
            &personal,
            &PersonalMutation {
                request_id: [43; 32],
                record_id: [42; 32],
                expected_parent: Some(category_head),
                value: None,
            },
        )
        .unwrap();
    let account = PersonalAccount::Imported {
        receipt: imported_receipt.clone(),
    };
    let annotation = PersonalMutation {
        request_id: [44; 32],
        record_id: [44; 32],
        expected_parent: None,
        value: Some(PersonalValue::Annotation {
            account: account.clone(),
            operation: [45; 32],
            text: "private activity annotation".into(),
            categories: vec![],
            friendly_label: None,
        }),
    };
    wallet
        .mutate_personal_records(&session, &personal, &annotation)
        .unwrap();
    let template = PersonalMutation {
        request_id: [46; 32],
        record_id: [46; 32],
        expected_parent: None,
        value: Some(PersonalValue::Template {
            account: account.clone(),
            payment: crate::pndr_api::PaymentLeg {
                root_hex: hex::encode(content.owner),
                asset_hex: hex::encode([1; 32]),
                amount: 7,
            },
            contact: None,
            memo: "private template suggestion".into(),
        }),
    };
    wallet
        .mutate_personal_records(&session, &personal, &template)
        .unwrap();
    let mut wrong_context = imported_receipt.clone();
    wrong_context.command.metadata.identity.network[0] ^= 1;
    assert!(
        wallet
            .mutate_personal_records(
                &session,
                &personal,
                &PersonalMutation {
                    request_id: [47; 32],
                    record_id: [47; 32],
                    expected_parent: None,
                    value: Some(PersonalValue::Note {
                        account: Some(PersonalAccount::Imported {
                            receipt: wrong_context
                        }),
                        text: "wrong context".into(),
                        categories: vec![]
                    }),
                }
            )
            .is_err()
    );
    assert_eq!(
        wallet
            .personal_records(&session, &personal)
            .unwrap()
            .summary
            .generation,
        5
    );
    // Mutating metadata after its exact native approval cannot replace frozen
    // package bytes. A separate fresh action is required for the changed cut.
    let stale_saved = root.0.join("stale-full.cecrp");
    let stale_plan = PortablePlan::new(
        portable::random_package_id().unwrap(),
        vec![MethodDescriptor::password([3; 16]).unwrap()],
    )
    .unwrap();
    let stale_action = wallet
        .prepare_composed_recovery(
            &session,
            current(),
            None,
            stale_plan,
            &stale_saved,
            &checker,
            &helpers,
        )
        .unwrap();
    wallet
        .mutate_personal_records(
            &session,
            &personal,
            &PersonalMutation {
                request_id: [48; 32],
                record_id: [48; 32],
                expected_parent: None,
                value: Some(PersonalValue::WalletLabel {
                    label: "private optional wallet label".into(),
                }),
            },
        )
        .unwrap();
    assert!(
        wallet
            .export_composed_recovery(
                &session,
                stale_action,
                current(),
                None,
                &checker,
                &helpers,
                |_, _, _| panic!("changed capture must refuse before opening method acquisition")
            )
            .is_err()
    );
    assert!(!stale_saved.exists());
    let cancelled = root.0.join("cancelled-full.cecrp");
    let cancelled_id = portable::random_package_id().unwrap();
    let cancelled_plan = PortablePlan::new(
        cancelled_id,
        vec![MethodDescriptor::password([3; 16]).unwrap()],
    )
    .unwrap();
    let cancelled_continuation = root.0.join(format!(
        "portable-recovery-{}.plan",
        hex::encode(cancelled_id)
    ));
    let before_cancel = wallet.copy_list(&session, &copies).unwrap();
    let cancelled_action = wallet
        .prepare_composed_saved_copy(
            &session,
            current(),
            None,
            cancelled_plan,
            &cancelled,
            &checker,
            &helpers,
        )
        .unwrap();
    assert!(!cancelled_continuation.exists());
    drop(cancelled_action);
    assert!(!cancelled.exists() && !cancelled_continuation.exists());
    assert_eq!(wallet.copy_list(&session, &copies).unwrap(), before_cancel);

    let plan = PortablePlan::new(
        portable::random_package_id().unwrap(),
        vec![MethodDescriptor::password([3; 16]).unwrap()],
    )
    .unwrap();
    let saved = root.0.join("full.cecrp");
    let continuation = root.0.join(format!(
        "portable-recovery-{}.plan",
        hex::encode(plan.package_id())
    ));
    let action = wallet
        .prepare_composed_saved_copy(
            &session,
            current(),
            None,
            plan.clone(),
            &saved,
            &checker,
            &helpers,
        )
        .unwrap();
    assert!(!continuation.exists());
    assert!(action.recovery_preview().accounts.is_empty());
    let intended = action.intended_capture().clone();
    let preview = action.recovery_preview().clone();
    assert_eq!(
        preview.personal.as_ref().unwrap().snapshot,
        wallet
            .personal_records(&session, &personal)
            .unwrap()
            .summary
    );
    let mut changed_approval = preview.clone();
    changed_approval.personal.as_mut().unwrap().snapshot.digest[0] ^= 1;
    wallet
        .register_saved_copy(
            &session,
            &mut copies,
            &action,
            [71; 32],
            [72; 32],
            "private predecessor P",
        )
        .unwrap();
    assert!(continuation.is_file() && !saved.exists());
    let expected_file = root.0.join("independent-restore-expectations");
    assert!(
        wallet
            .retain_saved_copy_expectations(&session, &copies, [72; 32], &expected_file)
            .is_err()
    );
    assert!(!expected_file.exists());
    let original = action.package_id();
    drop(action);
    let action = wallet
        .resume_registered_saved_copy(
            &session,
            &copies,
            [72; 32],
            current(),
            None,
            &checker,
            &helpers,
        )
        .unwrap();
    assert_eq!(action.package_id(), original);
    assert_eq!(action.destination(), saved.as_path());
    assert!(!saved.exists());
    crate::protected_setup::copies::fail_next_candidate_selection();
    assert!(matches!(
        wallet.export_saved_copy_composed(
            &session,
            &mut copies,
            [72; 32],
            action,
            current(),
            None,
            &checker,
            &helpers,
            |_, _, check| {
                check()?;
                Ok(vec![opening()])
            },
        ),
        Err(WalletError::PersistenceUncertain)
    ));
    let landed = fs::read(&saved).unwrap();
    assert!(matches!(
        wallet.resume_registered_saved_copy(
            &session,
            &copies,
            [72; 32],
            current(),
            None,
            &checker,
            &helpers
        ),
        Err(WalletError::PersistenceUncertain)
    ));
    assert!(matches!(
        wallet.refresh_copy_records(&session, &mut copies),
        Err(WalletError::PersistenceUncertain)
    ));
    let selected_predecessor = wallet.copy_list(&session, &copies).unwrap();
    let pending_saved = selected_predecessor.pending_operation.unwrap();
    assert_eq!(selected_predecessor.pending_copy, Some([72; 32]));
    assert_eq!(
        selected_predecessor.copies[0].latest,
        CopyCheckState::Prepared
    );
    let unavailable = root.0.join("temporarily-unavailable-package");
    fs::rename(&saved, &unavailable).unwrap();
    assert!(
        wallet
            .reconcile_copy_records(&session, &mut copies, pending_saved)
            .is_err()
    );
    assert!(
        wallet
            .reconcile_exported_saved_copy(&session, &mut copies, [72; 32], current(), None)
            .is_err()
    );
    let mut changed = landed.clone();
    changed[0] ^= 1;
    fs::write(&saved, changed).unwrap();
    fs::set_permissions(&saved, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        wallet
            .reconcile_copy_records(&session, &mut copies, pending_saved)
            .is_err()
    );
    assert_eq!(
        wallet.copy_list(&session, &copies).unwrap(),
        selected_predecessor
    );
    fs::remove_file(&saved).unwrap();
    fs::rename(&unavailable, &saved).unwrap();
    let saved_only = wallet
        .reconcile_exported_saved_copy(&session, &mut copies, [72; 32], current(), None)
        .unwrap();
    assert_eq!(fs::read(&saved).unwrap(), landed);
    assert_eq!(
        wallet
            .reconcile_exported_saved_copy(&session, &mut copies, [72; 32], current(), None)
            .unwrap(),
        saved_only
    );
    assert_eq!(saved_only.copies.len(), 1);
    assert_eq!(saved_only.copies[0].latest, CopyCheckState::Saved);
    assert!(saved_only.copies[0].last_success.is_none());
    assert!(
        portable::import_file_with_imports(
            &saved,
            &plan,
            opening(),
            &intended,
            &changed_approval,
            &checker,
            &helpers
        )
        .is_err()
    );
    let mut corrupted = fs::read(&saved).unwrap();
    let last = corrupted.len() - 1;
    corrupted[last] ^= 1;
    assert!(
        portable::import_bytes(
            &corrupted,
            &plan,
            opening(),
            &intended,
            &preview,
            &checker,
            Some(&helpers)
        )
        .is_err()
    );
    source_unavailable_open(&root.0, &saved, &plan, &intended, &preview);
    // Local custody enrollment does not enroll a package opening slot.
    assert!(
        portable::import_file_with_imports(
            &saved,
            &plan,
            MethodMaterial::Password {
                slot: [2; 16],
                password: Zeroizing::new(b"S01 disposable view custody".to_vec()),
            },
            &intended,
            &preview,
            &checker,
            &helpers,
        )
        .is_err()
    );
    // An authenticated in-memory/exchange opening is genuine package evidence,
    // but cannot appoint itself verified saved-file evidence.
    let raw_opened = portable::import_bytes(
        &fs::read(&saved).unwrap(),
        &plan,
        opening(),
        &intended,
        &preview,
        &checker,
        Some(&helpers),
    )
    .unwrap();
    assert!(raw_opened.saved_file_verification().is_err());
    let package = wallet
        .verify_saved_copy(
            &session,
            &mut copies,
            [72; 32],
            [73; 32],
            opening(),
            &checker,
            &helpers,
        )
        .unwrap();
    crate::protected_master_recovery::inactive::exercise_original_candidate(
        &package, &saved, &intended, &checker, &helpers, &root.0,
    );
    crate::native_restore_staging::exercise_durable_lock(
        &package, &saved, &intended, &checker, &helpers, &root.0,
    );
    let receipt = package.saved_file_verification().unwrap();
    let expected_digest = wallet
        .retain_saved_copy_expectations(&session, &copies, [72; 32], &expected_file)
        .unwrap();
    let restore_expected = crate::native_restore_staging::RestoreExpectations::read_selected(
        &expected_file,
        expected_digest,
    )
    .unwrap();
    assert_eq!(restore_expected.password_slot().unwrap(), [3; 16]);
    assert_eq!(
        wallet
            .retain_saved_copy_expectations(&session, &copies, [72; 32], &expected_file)
            .unwrap(),
        expected_digest
    );
    let mut wrong_digest = expected_digest;
    wrong_digest[0] ^= 1;
    assert!(
        crate::native_restore_staging::RestoreExpectations::read_selected(
            &expected_file,
            wrong_digest
        )
        .is_err()
    );
    let other = root.0.join("occupied-expectations");
    fs::write(&other, b"unrelated owner data").unwrap();
    fs::set_permissions(&other, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        wallet
            .retain_saved_copy_expectations(&session, &copies, [72; 32], &other)
            .is_err()
    );
    assert_eq!(fs::read(other).unwrap(), b"unrelated owner data");
    receipt.verify_location(&saved).unwrap();
    assert_eq!(receipt.body_version(), 3);
    assert_eq!(receipt.package_id(), plan.package_id());
    assert_eq!(receipt.ciphertext_digest(), package.ciphertext_digest());
    assert_eq!(
        receipt.ciphertext_len(),
        fs::metadata(&saved).unwrap().len()
    );
    assert_eq!(
        receipt.exercised_method(),
        crate::native_session::OpeningMethod::Password
    );
    assert_eq!(receipt.exercised_slot(), [3; 16]);
    assert_eq!(receipt.enrolled_methods().len(), 1);
    let predecessor_bytes = fs::read(&saved).unwrap();
    let verified_copy = wallet.copy_list(&session, &copies).unwrap();
    let predecessor_fact = verified_copy.copies[0].clone();
    assert_eq!(predecessor_fact.latest, CopyCheckState::Verified);
    assert_eq!(predecessor_fact.body_version, 3);
    assert_eq!(predecessor_fact.package_id, plan.package_id());
    assert_eq!(predecessor_fact.content_digest, preview.content_digest);
    assert_eq!(
        predecessor_fact.ciphertext_digest,
        Some(receipt.ciphertext_digest())
    );
    assert_eq!(
        predecessor_fact.ciphertext_len,
        Some(receipt.ciphertext_len())
    );
    assert_eq!(
        predecessor_fact.personal.as_ref(),
        Some(&preview.personal.as_ref().unwrap().snapshot)
    );
    assert_eq!(
        predecessor_fact
            .last_success
            .as_ref()
            .unwrap()
            .observed_unix_ms,
        receipt.verified_at_unix_ms()
    );
    assert_eq!(
        predecessor_fact.last_success.as_ref().unwrap().method,
        crate::native_session::OpeningMethod::Password
    );
    assert_eq!(
        predecessor_fact.last_success.as_ref().unwrap().slot,
        [3; 16]
    );
    assert_eq!(
        predecessor_fact.financial_adoption,
        MaterialState::Unsupported
    );
    assert_eq!(predecessor_fact.complete_set, MaterialState::Unsupported);
    // Component commitment refusal is structural only: this v3 package has no
    // independently verified CECS09LC companion or hardware set opener. Neither
    // missing components nor another file may be relabelled a complete set.
    {
        use crate::wallet_recovery_set::{
            ComponentIdentity, RecoverySetEnvelope, RecoverySetExpectation,
        };
        let expected_companion = b"independently expected CECS09LC component";
        let expected_set = RecoverySetExpectation {
            set_id: [84; 32],
            root_binding: [85; 32],
            enrollment: [86; 32],
            scope: preview.catalog.scope,
            package: ComponentIdentity::of(&predecessor_bytes),
            companion: ComponentIdentity::of(expected_companion),
            companion_recipient: [87; 32],
        };
        let absent_opener = root.0.join("absent-set-opener");
        for (package_component, companion_component) in [
            (predecessor_bytes.as_slice(), [].as_slice()),
            (predecessor_bytes.as_slice(), predecessor_bytes.as_slice()),
            (corrupted.as_slice(), expected_companion.as_slice()),
        ] {
            assert!(matches!(
                RecoverySetEnvelope::inspect(
                    &absent_opener,
                    &expected_set,
                    package_component,
                    companion_component,
                ),
                Err(WalletError::RecoveryGuarded)
            ));
        }
        assert!(!absent_opener.exists());
    }
    assert_eq!(
        predecessor_fact.service_availability,
        MaterialState::Unknown
    );
    assert!(!predecessor_fact.restored && !predecessor_fact.independent_survival_established);
    assert_ne!(saved_only, verified_copy);
    let second = root.0.join("second.cecrp");
    fs::copy(&saved, &second).unwrap();
    fs::set_permissions(&second, fs::Permissions::from_mode(0o600)).unwrap();
    // Identical ciphertext at Q is a distinct selection and has no success
    // until its own read/open. P's opaque receipt cannot verify Q's location.
    assert!(receipt.verify_location(&second).is_err());
    wallet
        .register_copy_location(
            &session,
            &mut copies,
            [72; 32],
            [74; 32],
            [75; 32],
            &second,
            "private independent Q",
        )
        .unwrap();
    let registered_q = wallet.copy_list(&session, &copies).unwrap();
    assert!(
        registered_q
            .copies
            .iter()
            .find(|c| c.reference == [74; 32])
            .unwrap()
            .last_success
            .is_none()
    );
    assert_eq!(
        registered_q
            .copies
            .iter()
            .find(|c| c.reference == [72; 32])
            .unwrap(),
        &predecessor_fact
    );
    let selected_path = directory.join("saved-copy-records-v1");
    let candidate_path = directory.join("saved-copy-records-v1-candidate");
    let selected_before_q = fs::read(&selected_path).unwrap();
    crate::protected_setup::copies::fail_next_candidate_selection();
    assert!(matches!(
        wallet.verify_saved_copy(
            &session,
            &mut copies,
            [74; 32],
            [76; 32],
            opening(),
            &checker,
            &helpers,
        ),
        Err(WalletError::PersistenceUncertain)
    ));
    let interrupted_at_unix_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    let retained_candidate = fs::read(&candidate_path).unwrap();
    assert_eq!(fs::read(&selected_path).unwrap(), selected_before_q);
    assert_eq!(fs::read(&saved).unwrap(), predecessor_bytes);
    let interrupted = wallet.copy_list(&session, &copies).unwrap();
    assert_eq!(
        interrupted
            .copies
            .iter()
            .find(|c| c.reference == [72; 32])
            .unwrap(),
        &predecessor_fact
    );
    assert!(
        interrupted
            .copies
            .iter()
            .find(|c| c.reference == [74; 32])
            .unwrap()
            .last_success
            .is_none()
    );
    wallet.close().unwrap();
    drop(personal);
    drop(copies);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, [11; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let mut copies = wallet.open_copy_records(&session, current()).unwrap();
    let personal = wallet.open_personal_records(&session, current()).unwrap();
    for unrelated in [[83; 32], [75; 32]] {
        assert!(
            wallet
                .reconcile_copy_records(&session, &mut copies, unrelated)
                .is_err()
        );
        assert_eq!(fs::read(&candidate_path).unwrap(), retained_candidate);
        assert_eq!(fs::read(&selected_path).unwrap(), selected_before_q);
    }
    // The admitted original remains uncertain while its verified file is
    // absent or changed. Neither refusal consumes/replaces the candidate.
    let interrupted_q = root.0.join("interrupted-q.cecrp");
    fs::rename(&second, &interrupted_q).unwrap();
    assert!(
        wallet
            .reconcile_copy_records(&session, &mut copies, [76; 32])
            .is_err()
    );
    assert_eq!(fs::read(&candidate_path).unwrap(), retained_candidate);
    assert_eq!(fs::read(&selected_path).unwrap(), selected_before_q);
    fs::write(&second, &corrupted).unwrap();
    fs::set_permissions(&second, fs::Permissions::from_mode(0o600)).unwrap();
    assert!(
        wallet
            .reconcile_copy_records(&session, &mut copies, [76; 32])
            .is_err()
    );
    assert_eq!(fs::read(&candidate_path).unwrap(), retained_candidate);
    assert_eq!(fs::read(&selected_path).unwrap(), selected_before_q);
    fs::remove_file(&second).unwrap();
    fs::rename(&interrupted_q, &second).unwrap();
    let reconciled = wallet
        .reconcile_copy_records(&session, &mut copies, [76; 32])
        .unwrap();
    assert!(!candidate_path.exists());
    // Exact selected ciphertext proves continuation used the retained original
    // receipt and observation, without another seal, opening or timestamp.
    assert_eq!(fs::read(&selected_path).unwrap(), retained_candidate);
    assert_eq!(fs::read(&saved).unwrap(), predecessor_bytes);
    assert_eq!(fs::read(&second).unwrap(), predecessor_bytes);
    let reconciled_q = reconciled
        .copies
        .iter()
        .find(|c| c.reference == [74; 32])
        .unwrap();
    assert_eq!(reconciled_q.latest, CopyCheckState::Verified);
    assert_eq!(
        reconciled_q.ciphertext_digest,
        Some(package.ciphertext_digest())
    );
    let original_q_success = reconciled_q.last_success.as_ref().unwrap();
    assert_eq!(original_q_success.operation, [76; 32]);
    assert!(original_q_success.observed_unix_ms <= interrupted_at_unix_ms);
    assert_eq!(
        original_q_success.method,
        crate::native_session::OpeningMethod::Password
    );
    assert_eq!(original_q_success.slot, [3; 16]);
    assert_eq!(
        reconciled
            .copies
            .iter()
            .find(|c| c.reference == [72; 32])
            .unwrap(),
        &predecessor_fact
    );
    let both_verified = wallet.copy_list(&session, &copies).unwrap();
    let q_success = both_verified
        .copies
        .iter()
        .find(|c| c.reference == [74; 32])
        .unwrap()
        .last_success
        .clone();
    assert!(q_success.is_some());
    assert_ne!(registered_q, both_verified);
    // A non-predecessor disposable location owns both corruption attempts.
    let damaged = root.0.join("damaged.cecrp");
    fs::write(&damaged, &corrupted).unwrap();
    fs::set_permissions(&damaged, fs::Permissions::from_mode(0o600)).unwrap();
    wallet
        .register_copy_location(
            &session,
            &mut copies,
            [72; 32],
            [77; 32],
            [78; 32],
            &damaged,
            "disposable damaged location",
        )
        .unwrap();
    assert!(
        wallet
            .verify_saved_copy(
                &session,
                &mut copies,
                [77; 32],
                [79; 32],
                opening(),
                &checker,
                &helpers
            )
            .is_err()
    );
    fs::write(&damaged, &predecessor_bytes[..predecessor_bytes.len() / 2]).unwrap();
    assert!(
        wallet
            .verify_saved_copy(
                &session,
                &mut copies,
                [77; 32],
                [80; 32],
                opening(),
                &checker,
                &helpers
            )
            .is_err()
    );
    assert!(fs::read(&saved).unwrap() == predecessor_bytes);
    let with_failures = wallet.copy_list(&session, &copies).unwrap();
    assert_eq!(
        with_failures
            .copies
            .iter()
            .find(|c| c.reference == [72; 32])
            .unwrap(),
        &predecessor_fact
    );
    let failed = with_failures
        .copies
        .iter()
        .find(|c| c.reference == [77; 32])
        .unwrap();
    assert_eq!(failed.latest, CopyCheckState::Failed);
    assert!(failed.last_success.is_none());
    let held_second = root.0.join("held-second.cecrp");
    fs::rename(&second, &held_second).unwrap();
    assert!(
        wallet
            .verify_saved_copy(
                &session,
                &mut copies,
                [74; 32],
                [81; 32],
                opening(),
                &checker,
                &helpers
            )
            .is_err()
    );
    let missing_q = wallet.copy_list(&session, &copies).unwrap();
    let q = missing_q
        .copies
        .iter()
        .find(|c| c.reference == [74; 32])
        .unwrap();
    assert_eq!(q.latest, CopyCheckState::Failed);
    assert_eq!(q.last_success, q_success);
    assert_eq!(
        missing_q
            .copies
            .iter()
            .find(|c| c.reference == [72; 32])
            .unwrap(),
        &predecessor_fact
    );
    assert!(fs::read(&saved).unwrap() == predecessor_bytes);
    fs::rename(&held_second, &second).unwrap();
    assert!(package.summary().accounts.is_empty());
    assert_eq!(
        package.verified_personal_snapshot().unwrap().summary(),
        preview.personal.as_ref().unwrap().snapshot
    );

    // B imports the same real viewing account under independent master custody.
    // Account sharing supplies neither same-wallet membership nor metadata key.
    let other_directory = root.0.join("independent-b");
    let mut other_custody = ProtectedSetup::create(
        &other_directory,
        [61; 32],
        Protection::Password {
            slot: [2; 16],
            password: b"S01 disposable view custody",
        },
        [62; 32],
        [63; 32],
        "independent B account",
    )
    .unwrap();
    other_custody.allocate_initial_catalog(current()).unwrap();
    let other_recipient = other_custody.import_recipient(current()).unwrap();
    let other_preview = view::preview(&content, &other_recipient).unwrap();
    let other_view_file = root.0.join("shared-to-b.age");
    view::protect(&content, &other_recipient, &other_preview, &helpers)
        .unwrap()
        .save_new(&other_view_file)
        .unwrap();
    let other_approval = ImportedAccountApproval {
        request_id: [64; 32],
        destination: other_custody.import_destination().unwrap(),
        recipient: selected_spending::recipient_digest(&other_recipient),
        identity: approval.identity,
        origin: cec_wallet_catalog::ImportedOrigin::Viewing,
        authority_digest: expected.content_digest,
    };
    let other_imported = other_custody
        .import_viewing_saved(
            current(),
            &other_view_file,
            &expected,
            &other_approval,
            &checker,
            &helpers,
        )
        .unwrap();
    assert!(
        other_imported.receipt().command.metadata.identity
            == imported_receipt.command.metadata.identity
    );
    assert!(other_imported.receipt().command.scope != imported_receipt.command.scope);
    drop(other_imported);
    drop(other_custody);
    let (mut other_wallet, other_session) = NativeWallet::begin_open(&other_directory, [61; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let other_records = other_wallet
        .open_personal_records(&other_session, current())
        .unwrap();
    let other_value = other_wallet
        .mutate_personal_records(
            &other_session,
            &other_records,
            &PersonalMutation {
                request_id: [65; 32],
                record_id: [65; 32],
                expected_parent: None,
                value: Some(PersonalValue::Note {
                    account: None,
                    text: "independent B private marker".into(),
                    categories: vec![],
                }),
            },
        )
        .unwrap();
    assert!(
        other_wallet
            .preview_personal_application(&other_session, &other_records, &package)
            .is_err()
    );
    assert_eq!(
        other_wallet
            .personal_records(&other_session, &other_records)
            .unwrap()
            .summary,
        other_value.summary
    );
    assert!(
        wallet
            .personal_records(&session, &personal)
            .unwrap()
            .records
            .iter()
            .any(|r| matches!(&r.value,
        Some(crate::native_session::PersonalValueView::Note {text,..}) if text == PRIVATE_MARKER))
    );
    other_wallet.close().unwrap();
    let raw_observation = wallet
        .observe_recovery(
            &session,
            current(),
            Some(RecoveryEvidence::Portable(&raw_opened)),
        )
        .unwrap();
    assert!(
        !wallet
            .recovery_inventory(&session, &raw_observation)
            .unwrap()
            .selected_capture
            .unwrap()
            .saved_copy_verified
    );
    let mut observation = wallet
        .observe_recovery(
            &session,
            current(),
            Some(RecoveryEvidence::Portable(&package)),
        )
        .unwrap();
    let inventory = wallet.recovery_inventory(&session, &observation).unwrap();
    assert_eq!(inventory.personal_records, MaterialState::Included);
    assert!(
        inventory.personal.current_matches_capture
            && inventory.personal.saved_copy_verified
            && inventory.personal.inactive_opened
    );
    assert!(inventory.personal.applied.is_none());
    let facts = inventory.selected_capture.as_ref().unwrap();
    assert!(facts.saved_copy_verified && facts.opened_on_this_platform && !facts.restored);
    assert_eq!(
        facts.opening_methods,
        vec![crate::native_session::OpeningMethod::Password]
    );
    assert!(facts.opening_methods_established);
    assert_eq!(
        inventory.capture_verified,
        Some(package.inventory_verified_at())
    );
    assert_eq!(inventory.rows.len(), 2);
    let viewing = inventory
        .rows
        .iter()
        .find(|r| r.origin == RecoveryOrigin::ImportedViewing)
        .unwrap();
    assert_eq!(viewing.financial_material, MaterialState::Included);
    let derived = inventory
        .rows
        .iter()
        .find(|r| r.origin == RecoveryOrigin::Derived)
        .unwrap();
    assert_eq!(derived.financial_material, MaterialState::Missing);
    assert!(!inventory.whole_wallet_complete && inventory.later_inventory_unknown);
    let captured_personal = inventory.personal.captured.clone();
    wallet
        .mutate_personal_records(
            &session,
            &personal,
            &PersonalMutation {
                request_id: [49; 32],
                record_id: [41; 32],
                expected_parent: Some(first.records[0].revision),
                value: Some(PersonalValue::Note {
                    account: None,
                    text: "later edit excluded from saved snapshot".into(),
                    categories: vec![],
                }),
            },
        )
        .unwrap();
    // Original independently retained scope remains the validator for old
    // bytes after current metadata changes; verification never recaptures it.
    let old_again = wallet
        .verify_saved_copy(
            &session,
            &mut copies,
            [72; 32],
            [82; 32],
            opening(),
            &checker,
            &helpers,
        )
        .unwrap();
    assert!(old_again.summary() == &preview);
    assert_eq!(old_again.ciphertext_digest(), package.ciphertext_digest());
    // Durable owning copy evidence explicitly joins S01 without taking a
    // renderer DTO or acquiring package/custody data during projection.
    let mut from_copies = wallet.observe_recovery(&session, current(), None).unwrap();
    wallet
        .record_copy_observation(&session, &mut from_copies, &copies)
        .unwrap();
    let projected_copies = wallet.recovery_inventory(&session, &from_copies).unwrap();
    assert!(
        projected_copies
            .saved_copies
            .as_ref()
            .unwrap()
            .copies
            .iter()
            .any(|c| c.reference == [72; 32] && c.last_success.is_some())
    );
    assert!(
        projected_copies
            .selected_capture
            .as_ref()
            .unwrap()
            .saved_copy_verified
    );
    assert!(
        projected_copies.capture_verified.is_none(),
        "durable history must not invent an Instant"
    );
    assert!(!projected_copies.personal.current_matches_capture);
    assert!(
        projected_copies
            .rows
            .iter()
            .any(|r| r.origin == RecoveryOrigin::ImportedViewing
                && r.financial_material == MaterialState::Included)
    );
    assert!(!projected_copies.whole_wallet_complete);
    let copy_selection_before = fs::read(directory.join("saved-copy-records-v1")).unwrap();
    for _ in 0..3 {
        assert_eq!(
            wallet.recovery_inventory(&session, &from_copies).unwrap(),
            projected_copies
        );
    }
    assert_eq!(
        fs::read(directory.join("saved-copy-records-v1")).unwrap(),
        copy_selection_before
    );
    let private_output = serde_json::to_string(&projected_copies).unwrap();
    assert!(!private_output.contains(PRIVATE_MARKER));
    assert!(!private_output.contains(saved.to_str().unwrap()));
    assert!(!private_output.contains(directory.to_str().unwrap()));
    let old_receipt = wallet.copy_list(&session, &copies).unwrap();
    assert_eq!(
        old_receipt
            .copies
            .iter()
            .find(|c| c.reference == [72; 32])
            .unwrap()
            .personal,
        predecessor_fact.personal
    );
    wallet
        .refresh_recovery(&session, current(), &mut observation)
        .unwrap();
    let historical = wallet.recovery_inventory(&session, &observation).unwrap();
    assert_eq!(historical.personal.captured, captured_personal);
    assert!(!historical.personal.current_matches_capture);
    assert!(historical.personal.saved_copy_verified);
    assert_eq!(historical.rows, inventory.rows);
    wallet
        .declare_recovery_exposure(&session, &mut observation)
        .unwrap();
    let before = wallet.recovery_inventory(&session, &observation).unwrap();
    let held_catalog = root.0.join("held-catalog");
    fs::rename(directory.join("catalog"), &held_catalog).unwrap();
    assert!(
        wallet
            .refresh_recovery(&session, current(), &mut observation)
            .is_err()
    );
    let unavailable = wallet.recovery_inventory(&session, &observation).unwrap();
    assert_eq!(unavailable.rows, before.rows);
    assert_eq!(unavailable.selected_capture, before.selected_capture);
    assert_eq!(unavailable.capture_verified, before.capture_verified);
    assert_eq!(unavailable.capture_observed, before.capture_observed);
    assert_eq!(unavailable.catalog_observed, before.catalog_observed);
    assert_eq!(unavailable.obligations, before.obligations);
    assert_eq!(unavailable.exposure, before.exposure);
    assert_eq!(unavailable.exposure_observed, before.exposure_observed);
    assert_ne!(
        unavailable.refresh,
        crate::native_session::ObservationState::RetainedLocal
    );
    fs::rename(&held_catalog, directory.join("catalog")).unwrap();
    let durable_copies = wallet.copy_list(&session, &copies).unwrap();
    let safe = serde_json::to_string(&durable_copies).unwrap();
    assert!(!safe.contains(PRIVATE_MARKER));
    assert!(!safe.contains(root.0.to_str().unwrap()));
    assert!(!format!("{copies:?} {durable_copies:?}").contains("private predecessor P"));
    wallet.close().unwrap();
    drop(personal);
    drop(copies);
    let (mut reopened_copies_wallet, reopened_copies_session) =
        NativeWallet::begin_open(&directory, [11; 32])
            .unwrap()
            .open_methods(current())
            .unwrap();
    let reopened_copies = reopened_copies_wallet
        .open_copy_records(&reopened_copies_session, current())
        .unwrap();
    assert_eq!(
        reopened_copies_wallet
            .copy_list(&reopened_copies_session, &reopened_copies)
            .unwrap(),
        durable_copies
    );
    // Display reuses authenticated local facts and never replaces the original
    // verification cuts with a fresh display-time observation.
    for _ in 0..3 {
        assert_eq!(
            reopened_copies_wallet
                .copy_list(&reopened_copies_session, &reopened_copies)
                .unwrap(),
            durable_copies
        );
    }
    reopened_copies_wallet.close().unwrap();
    drop(reopened_copies);
    // The saved-file opening above was source-unavailable. Application is a
    // separate real path into independently authenticated earlier custody of
    // the same original wallet, restored only at its original native path.
    let held_source = root.0.join("held-source-custody");
    fs::rename(&directory, &held_source).unwrap();
    fs::rename(&earlier, &directory).unwrap();
    let (mut destination, destination_session) = NativeWallet::begin_open(&directory, [11; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let destination_records = destination
        .open_personal_records(&destination_session, current())
        .unwrap();
    assert_eq!(
        destination
            .personal_records(&destination_session, &destination_records)
            .unwrap()
            .summary
            .live_records,
        0
    );
    assert!(
        destination
            .preview_personal_application(&destination_session, &destination_records, &raw_opened)
            .is_err()
    );
    let application = destination
        .preview_personal_application(&destination_session, &destination_records, &package)
        .unwrap();
    let authorization = destination
        .approve(&destination_session, application.authorization_preview())
        .unwrap();
    let applied = destination
        .apply_personal_records(
            &destination_session,
            &destination_records,
            &application,
            &authorization,
        )
        .unwrap();
    assert_eq!(
        applied.summary(),
        &preview.personal.as_ref().unwrap().snapshot
    );
    assert!(applied.view().records.iter().any(|r| r.value.is_none()));
    let mut applied_observation = destination
        .observe_recovery(
            &destination_session,
            current(),
            Some(RecoveryEvidence::Portable(&package)),
        )
        .unwrap();
    destination
        .record_personal_application(&destination_session, &mut applied_observation, &applied)
        .unwrap();
    let applied_inventory = destination
        .recovery_inventory(&destination_session, &applied_observation)
        .unwrap();
    assert_eq!(
        applied_inventory.personal.applied.as_ref(),
        Some(applied.summary())
    );
    let duplicate = destination
        .preview_personal_application(&destination_session, &destination_records, &package)
        .unwrap();
    let duplicate_authorization = destination
        .approve(&destination_session, duplicate.authorization_preview())
        .unwrap();
    let reapplied = destination
        .apply_personal_records(
            &destination_session,
            &destination_records,
            &duplicate,
            &duplicate_authorization,
        )
        .unwrap();
    assert_eq!(reapplied.summary(), applied.summary());
    destination.close().unwrap();
    drop(destination_records);
    let (mut reopened, reopened_session) = NativeWallet::begin_open(&directory, [11; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let reopened_records = reopened
        .open_personal_records(&reopened_session, current())
        .unwrap();
    let recovered = reopened
        .personal_records(&reopened_session, &reopened_records)
        .unwrap();
    assert_eq!(
        recovered.summary,
        preview.personal.as_ref().unwrap().snapshot
    );
    assert!(recovered.records.iter().any(|r| matches!(&r.value, Some(crate::native_session::PersonalValueView::Note {text,..}) if text == PRIVATE_MARKER)));
    reopened
        .mutate_personal_records(
            &reopened_session,
            &reopened_records,
            &PersonalMutation {
                request_id: [50; 32],
                record_id: [41; 32],
                expected_parent: Some(first.records[0].revision),
                value: None,
            },
        )
        .unwrap();
    let before_refused = fs::read(directory.join("personal-records-v1")).unwrap();
    assert!(
        reopened
            .preview_personal_application(&reopened_session, &reopened_records, &package)
            .is_err()
    );
    assert!(fs::read(directory.join("personal-records-v1")).unwrap() == before_refused);
    reopened.close().unwrap();
    // The metadata-aware package is deliberately unsupported by the distinct
    // cold financial/master adoption consumer; it cannot silently drop records.
    assert!(package.into_validated_master().is_err());
}
