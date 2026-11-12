//! Genuine bounded native standing-policy caller. Reuses the S03 signed viewing
//! fixture and actual saved v3 verification; no chain or financial actor.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_wallet::{
    native_session::{LifecycleEvent, NativeWallet},
    protected_setup::{Credential, ProtectedSetup, Protection},
};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::DirBuilderExt,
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
#[path = "support/saved_copy_fixture.rs"]
mod saved_copy_fixture;

#[test]
#[ignore = "explicit compatible offline viewing helper selection; genuine native standing policy"]
fn ordinary_library_policy_revision_reopens_reconciles_and_refuses_late_authority() {
    use cec_disclosure::{
        account_view::{self as view, ImportExpectations, PinnedHelpers},
        bounded_worker::PinnedSealWorker,
    };
    use cec_wallet::{
        native_session::{
            BackupPasswords, BackupTurnState, CopyCheckState, MaterialState, OpeningMethod,
        },
        personal_records::{PersonalMutation, PersonalValue},
        pndr_recovery_kit::ArchiveWorkerPin,
        protected_setup::ImportedAccountApproval,
        selected_spending,
        wallet_recovery_package::{
            OfflineChecker,
            portable::{self, MethodDescriptor, MethodMaterial, PortablePlan},
        },
    };
    use saved_copy_fixture::{content, helper};
    use zeroize::Zeroizing;
    const MARKER: &str = "S04_POLICY_PRIVATE_RECORD_MARKER";
    let root = Scratch(PathBuf::from("/dev/shm").join(format!(
        "cec-s04-policy-{}-{}",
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
    let (fixture, fixture_hash) = helper(
        &root.0,
        "CEC_S01_ND1_FIXTURE",
        "nd1",
        "be88fe429884c62b034a5137648372b05187e331650493d880d2e348503b61b3",
    );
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
    let material = || MethodMaterial::Password {
        slot: [3; 16],
        password: Zeroizing::new(b"independent portable package password".to_vec()),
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
    let saved_only = wallet.copy_list(&session, &records).unwrap();
    assert_eq!(saved_only.copies.len(), 1);
    assert_eq!(saved_only.copies[0].latest, CopyCheckState::Saved);
    assert!(saved_only.copies[0].last_success.is_none());
    // Local custody's enrolled password cannot open the separately enrolled
    // portable package password, even though its slot ID is known.
    assert!(
        wallet
            .verify_saved_copy(
                &session,
                &mut records,
                [17; 32],
                [18; 32],
                MethodMaterial::Password {
                    slot: [3; 16],
                    password: Zeroizing::new(b"S03 ordinary encrypted custody".to_vec())
                },
                &checker,
                &helpers
            )
            .is_err()
    );
    let opened = wallet
        .verify_saved_copy(
            &session,
            &mut records,
            [17; 32],
            [19; 32],
            material(),
            &checker,
            &helpers,
        )
        .unwrap();
    assert!(opened.summary() == &preview);
    let verified = wallet.copy_list(&session, &records).unwrap();
    let fact = &verified.copies[0];
    assert_eq!(fact.latest, CopyCheckState::Verified);
    assert_eq!(fact.body_version, 3);
    assert!(!preview.known_uncovered.is_empty());
    assert_eq!(fact.package_id, plan.package_id());
    assert_eq!(fact.content_digest, preview.content_digest);
    assert_eq!(fact.ciphertext_digest, Some(opened.ciphertext_digest()));
    assert_eq!(
        fact.ciphertext_len,
        Some(fs::metadata(&saved).unwrap().len())
    );
    assert_eq!(
        fact.personal.as_ref(),
        Some(&preview.personal.as_ref().unwrap().snapshot)
    );
    assert_eq!(
        fact.last_success.as_ref().unwrap().method,
        OpeningMethod::Password
    );
    assert_eq!(fact.last_success.as_ref().unwrap().slot, [3; 16]);
    assert!(fact.last_success.as_ref().unwrap().observed_unix_ms > 0);
    assert_eq!(fact.financial_adoption, MaterialState::Unsupported);
    assert!(!fact.restored && !fact.independent_survival_established);
    const PACKAGE_PASSWORD: &[u8] = b"independent portable package password";
    let destination = root.0.join("approved-backups");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&destination)
        .unwrap();
    let mut policy = wallet.open_backup_policy(&session, current()).unwrap();
    assert!(
        !wallet
            .backup_policy_view(&session, &policy)
            .unwrap()
            .enabled
    );
    let unapproved_files = files(&root.0);
    let unapproved = wallet
        .backup_host_turn_with(
            &session,
            &mut policy,
            &mut records,
            Some(current()),
            &checker,
            &helpers,
            |_, _| panic!("unenrolled policy acquired credentials"),
        )
        .unwrap();
    assert_eq!(unapproved.latest, BackupTurnState::Unenrolled);
    assert!(files(&root.0) == unapproved_files);
    let enrollment = wallet
        .preview_backup_policy(
            &session,
            &mut policy,
            &records,
            [30; 32],
            [31; 32],
            [17; 32],
            &destination,
            PACKAGE_PASSWORD,
            &checker,
            &helpers,
        )
        .unwrap();
    let consent = enrollment.native_consent();
    assert!(consent.root_bearing && consent.wallet_notes_only);
    assert_eq!(consent.derived.len(), 1);
    assert_eq!(consent.derived[0].path, preview.known_uncovered[0]);
    assert_eq!(consent.imported_contexts.len(), 1);
    let (origin, imported_context) = &consent.imported_contexts[0];
    assert_eq!(
        *origin,
        cec_wallet::native_session::RecoveryOrigin::ImportedViewing
    );
    assert_eq!(imported_context.owner, viewing.owner);
    assert_eq!(imported_context.network, context.network);
    assert_eq!(imported_context.configuration, context.configuration);
    assert_eq!(imported_context.profile, context.profile);
    assert_eq!(imported_context.genesis, context.genesis);
    assert_eq!(consent.destination, destination);
    assert_eq!(consent.method, OpeningMethod::Password);
    assert_eq!(consent.maximum_captures, 4);
    assert_eq!(consent.maximum_locations, 32);
    assert_eq!(consent.maximum_copy_operations, 256);
    assert_eq!(consent.maximum_policy_originals, 4);
    assert_eq!(consent.copy_plaintext_bytes, 64 * 1024 * 1024);
    assert_eq!(consent.policy_plaintext_bytes, 16 * 1024 * 1024);
    assert_eq!(format!("{consent:?}"), "BackupPolicyConsent([REDACTED])");
    // A renderer's ordinary approval cannot turn policy DATA into root export
    // authority. Enrollment needs its own exact CURRENT-sensitive approval.
    assert!(
        wallet
            .approve(&session, enrollment.authorization_preview())
            .is_err()
    );
    let grant = wallet
        .authorize_sensitive(&session, enrollment.authorization_preview(), current())
        .unwrap();
    let enrolled = wallet
        .enroll_backup_policy(&session, &mut policy, &enrollment, &grant)
        .unwrap();
    assert!(enrolled.enabled);
    assert_eq!(enrolled.selected_copy, Some([17; 32]));
    assert_eq!(
        wallet
            .enroll_backup_policy(&session, &mut policy, &enrollment, &grant)
            .unwrap(),
        enrolled
    );
    // Changed bytes cannot reuse the original enrollment operation.
    if let Ok(changed) = wallet.preview_backup_policy(
        &session,
        &mut policy,
        &records,
        [30; 32],
        [32; 32],
        [17; 32],
        &destination,
        PACKAGE_PASSWORD,
        &checker,
        &helpers,
    ) {
        let changed_grant = wallet
            .authorize_sensitive(&session, changed.authorization_preview(), current())
            .unwrap();
        assert!(
            wallet
                .enroll_backup_policy(&session, &mut policy, &changed, &changed_grant,)
                .is_err()
        );
    }
    let other_directory = root.0.join("other-custody");
    create(&other_directory, [9; 32]);
    let (other, other_session) = NativeWallet::begin_open(&other_directory, [9; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    assert!(wallet.backup_policy_view(&other_session, &policy).is_err());
    assert!(other.backup_policy_view(&other_session, &policy).is_err());
    assert!(
        other
            .backup_host_turn(
                &other_session,
                &mut policy,
                &mut records,
                Some(current()),
                Some(BackupPasswords {
                    sealing: PACKAGE_PASSWORD,
                    opening: PACKAGE_PASSWORD
                }),
                &checker,
                &helpers,
            )
            .is_err()
    );
    other.close().unwrap();
    wallet.close().unwrap();
    drop(personal);
    drop(records);
    drop(policy);

    // Persisted permission never opens custody: this is a new normally
    // authenticated session, followed by acquisition of its protected handles.
    let (mut wallet, session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let personal = wallet.open_personal_records(&session, current()).unwrap();
    let mut records = wallet.open_copy_records(&session, current()).unwrap();
    let mut policy = wallet.open_backup_policy(&session, current()).unwrap();
    let restored_policy = wallet.backup_policy_view(&session, &policy).unwrap();
    assert_eq!(restored_policy.revision, enrolled.revision);
    assert_eq!(restored_policy.selected_copy, enrolled.selected_copy);
    assert_eq!(restored_policy.last_verified, enrolled.last_verified);
    assert!(restored_policy.enabled);
    let cut = wallet
        .mutate_personal_records(
            &session,
            &personal,
            &PersonalMutation {
                request_id: [33; 32],
                record_id: [33; 32],
                expected_parent: None,
                value: Some(PersonalValue::Note {
                    account: None,
                    text: "S04 permitted later personal cut".into(),
                    categories: vec![],
                }),
            },
        )
        .unwrap()
        .summary;
    let base_bytes = fs::read(&saved).unwrap();
    let before_missing = files(&root.0);
    let awaiting = wallet
        .backup_host_turn(
            &session,
            &mut policy,
            &mut records,
            None,
            None,
            &checker,
            &helpers,
        )
        .unwrap();
    assert_eq!(awaiting.latest, BackupTurnState::AwaitingFactor);
    assert_eq!(awaiting.selected_copy, Some([17; 32]));
    assert!(awaiting.pending_original.is_none());
    assert!(files(&root.0) == before_missing);
    assert!(
        wallet
            .backup_host_turn(
                &session,
                &mut policy,
                &mut records,
                Some(Credential::Password {
                    slot: [2; 16],
                    password: b"wrong current custody credential"
                }),
                Some(BackupPasswords {
                    sealing: PACKAGE_PASSWORD,
                    opening: PACKAGE_PASSWORD
                }),
                &checker,
                &helpers,
            )
            .is_err()
    );
    assert!(files(&root.0) == before_missing);
    // The approved slot/name alone does not authorize another credential.
    let wrong = wallet.backup_host_turn(
        &session,
        &mut policy,
        &mut records,
        Some(current()),
        Some(BackupPasswords {
            sealing: b"unauthorized replacement",
            opening: PACKAGE_PASSWORD,
        }),
        &checker,
        &helpers,
    );
    assert!(wrong.is_err());
    assert_eq!(
        wallet
            .backup_policy_view(&session, &policy)
            .unwrap()
            .selected_copy,
        Some([17; 32])
    );
    let pending = wallet
        .backup_host_turn(
            &session,
            &mut policy,
            &mut records,
            Some(current()),
            Some(BackupPasswords {
                sealing: PACKAGE_PASSWORD,
                opening: PACKAGE_PASSWORD,
            }),
            &checker,
            &helpers,
        )
        .unwrap();
    assert_eq!(pending.latest, BackupTurnState::VerifiedPendingSelection);
    assert_eq!(pending.selected_copy, Some([17; 32]));
    let original = pending.pending_original.unwrap();
    let all_copies = wallet.copy_list(&session, &records).unwrap();
    assert_eq!(all_copies.copies.len(), 2);
    let successor = all_copies
        .copies
        .iter()
        .find(|c| c.reference != [17; 32])
        .unwrap()
        .clone();
    assert_eq!(successor.latest, CopyCheckState::Verified);
    assert_eq!(successor.personal.as_ref(), Some(&cut));
    assert_ne!(successor.package_id, plan.package_id());
    assert_ne!(successor.original_operation, fact.original_operation);
    assert_eq!(successor.financial_adoption, MaterialState::Unsupported);
    assert!(!successor.restored && !successor.independent_survival_established);
    assert_eq!(
        successor.last_success.as_ref().unwrap().method,
        OpeningMethod::Password
    );
    let published = files(&destination);
    let package_files: Vec<_> = published
        .keys()
        .filter(|path| {
            path.extension()
                .is_some_and(|extension| extension == "cecrp")
        })
        .collect();
    assert_eq!(package_files.len(), 1);
    assert_eq!(
        published.len(),
        4,
        "retain plan, candidate and consumed seal history"
    );
    assert!(fs::read(&saved).unwrap() == base_bytes);
    // Deterministic cross-component interruption: S03's genuine saved receipt
    // is durable, but S04 has deliberately not selected the successor yet.
    wallet.close().unwrap();
    drop(personal);
    drop(records);
    drop(policy);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let personal = wallet.open_personal_records(&session, current()).unwrap();
    let mut records = wallet.open_copy_records(&session, current()).unwrap();
    let mut policy = wallet.open_backup_policy(&session, current()).unwrap();
    let reopened = wallet.backup_policy_view(&session, &policy).unwrap();
    assert_eq!(reopened.pending_original, Some(original));
    assert_eq!(reopened.selected_copy, Some([17; 32]));
    assert!(
        wallet
            .reconcile_backup_policy(&session, &mut policy, &mut records, [255; 32])
            .is_err()
    );
    let selected = wallet
        .reconcile_backup_policy(&session, &mut policy, &mut records, original)
        .unwrap();
    assert_eq!(selected.selected_original, Some(original));
    assert_eq!(selected.selected_copy, Some(successor.reference));
    assert!(selected.pending_original.is_none());
    assert_eq!(
        wallet.copy_list(&session, &records).unwrap().copies,
        all_copies.copies
    );
    assert!(files(&destination) == published);
    assert!(fs::read(&saved).unwrap() == base_bytes);
    // Reconciliation is exact and idempotent, including original timestamp and
    // exercised method; it does not rerun package password KDF/validation.
    assert_eq!(
        wallet
            .reconcile_backup_policy(&session, &mut policy, &mut records, original,)
            .unwrap(),
        selected
    );
    let mut observation = wallet.observe_recovery(&session, current(), None).unwrap();
    wallet
        .record_copy_observation(&session, &mut observation, &records)
        .unwrap();
    wallet
        .record_backup_policy_observation(&session, &mut observation, &policy)
        .unwrap();
    let inventory = wallet.recovery_inventory(&session, &observation).unwrap();
    assert_eq!(inventory.backup_policy.as_ref(), Some(&selected));
    assert_eq!(
        inventory.saved_copies.as_ref(),
        Some(&wallet.copy_list(&session, &records).unwrap())
    );
    assert!(!inventory.whole_wallet_complete);
    assert_eq!(
        inventory.backup_policy.as_ref().unwrap().financial_adoption,
        MaterialState::Unsupported
    );
    assert!(!inventory.backup_policy.as_ref().unwrap().gaps.is_empty());
    let safe_inventory = serde_json::to_string(&inventory).unwrap();
    for private in [
        MARKER,
        "S04 permitted later personal cut",
        directory.to_str().unwrap(),
        destination.to_str().unwrap(),
        std::str::from_utf8(PACKAGE_PASSWORD).unwrap(),
    ] {
        assert!(!safe_inventory.contains(private));
    }
    let before = files(&root.0);
    for _ in 0..2 {
        let unchanged = wallet
            .backup_host_turn_with(
                &session,
                &mut policy,
                &mut records,
                None,
                &checker,
                &helpers,
                |_, _| panic!("unchanged turn acquired package credentials"),
            )
            .unwrap();
        assert_eq!(unchanged.selected_copy, selected.selected_copy);
        assert!(unchanged.pending_original.is_none());
        wallet.backup_policy_view(&session, &policy).unwrap();
        wallet.copy_list(&session, &records).unwrap();
        let projected = wallet.recovery_inventory(&session, &observation).unwrap();
        assert_eq!(projected.backup_policy, inventory.backup_policy);
        assert_eq!(projected.saved_copies, inventory.saved_copies);
    }
    assert!(files(&root.0) == before);
    wallet
        .postpone_copy_verification(&session, &mut records, [34; 32])
        .unwrap();
    let before_bookkeeping = files(&root.0);
    wallet
        .backup_host_turn_with(
            &session,
            &mut policy,
            &mut records,
            None,
            &checker,
            &helpers,
            |_, _| panic!("copy bookkeeping recursively triggered a package"),
        )
        .unwrap();
    assert!(files(&root.0) == before_bookkeeping);
    let public =
        serde_json::to_string(&wallet.backup_policy_view(&session, &policy).unwrap()).unwrap();
    for private in [
        MARKER,
        "S04 permitted later personal cut",
        directory.to_str().unwrap(),
        destination.to_str().unwrap(),
        std::str::from_utf8(PACKAGE_PASSWORD).unwrap(),
    ] {
        assert!(!public.contains(private));
        assert!(!format!("{policy:?} {selected:?}").contains(private));
    }
    wallet
        .mutate_personal_records(
            &session,
            &personal,
            &PersonalMutation {
                request_id: [35; 32],
                record_id: [35; 32],
                expected_parent: None,
                value: Some(PersonalValue::Note {
                    account: None,
                    text: "S04 admitted original before lifecycle revocation".into(),
                    categories: vec![],
                }),
            },
        )
        .unwrap();
    // Another directory at the same pathname cannot inherit destination consent.
    let held_destination = root.0.join("retained-approved-directory");
    fs::rename(&destination, &held_destination).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&destination)
        .unwrap();
    let before_replacement = files(&root.0);
    let replaced = wallet.backup_host_turn_with(
        &session,
        &mut policy,
        &mut records,
        Some(current()),
        &checker,
        &helpers,
        |_, _| panic!("replacement directory reached factor acquisition"),
    );
    assert!(replaced.is_err() || replaced.unwrap().latest == BackupTurnState::NeedsReview);
    assert!(files(&root.0) == before_replacement);
    assert_eq!(
        wallet
            .backup_policy_view(&session, &policy)
            .unwrap()
            .selected_copy,
        Some(successor.reference)
    );
    fs::remove_dir(&destination).unwrap();
    fs::rename(&held_destination, &destination).unwrap();
    let lifecycle = wallet.lifecycle_handle();
    assert!(
        wallet
            .backup_host_turn_with(
                &session,
                &mut policy,
                &mut records,
                Some(current()),
                &checker,
                &helpers,
                |_, check| {
                    check()?;
                    lifecycle.notify(LifecycleEvent::ManualLock).unwrap();
                    Ok(Some(BackupPasswords {
                        sealing: PACKAGE_PASSWORD,
                        opening: PACKAGE_PASSWORD,
                    }))
                },
            )
            .is_err()
    );
    assert!(wallet.backup_policy_view(&session, &policy).is_err());
    let after_lock_files = files(&destination);
    for (path, bytes) in &published {
        assert!(after_lock_files.get(path) == Some(bytes));
    }
    let added: Vec<_> = after_lock_files
        .keys()
        .filter(|path| !published.contains_key(*path))
        .collect();
    assert_eq!(added.len(), 1, "retain the admitted original's frozen plan");
    assert_eq!(added[0].extension().unwrap(), "plan");
    assert_eq!(
        after_lock_files
            .keys()
            .filter(|path| path.extension().is_some_and(|e| e == "cecrp"))
            .count(),
        package_files.len()
    );
    wallet.close().unwrap();
    drop(personal);
    drop(records);
    drop(policy);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let personal = wallet.open_personal_records(&session, current()).unwrap();
    let mut records = wallet.open_copy_records(&session, current()).unwrap();
    let mut policy = wallet.open_backup_policy(&session, current()).unwrap();
    let after_lock = wallet.backup_policy_view(&session, &policy).unwrap();
    assert_eq!(after_lock.selected_copy, Some(successor.reference));
    assert!(after_lock.pending_original.is_some());
    assert_ne!(after_lock.pending_original, Some(original));
    assert_eq!(
        wallet.copy_list(&session, &records).unwrap().copies.len(),
        3
    );
    let before_scope = files(&destination);
    wallet
        .mutate_personal_records(
            &session,
            &personal,
            &PersonalMutation {
                request_id: [36; 32],
                record_id: [36; 32],
                expected_parent: None,
                value: Some(PersonalValue::Preference {
                    appearance: cec_wallet::personal_records::Appearance::Dark,
                }),
            },
        )
        .unwrap();
    let scope_refused = wallet.backup_host_turn_with(
        &session,
        &mut policy,
        &mut records,
        Some(current()),
        &checker,
        &helpers,
        |_, _| panic!("unapproved personal class reached factor acquisition"),
    );
    assert!(
        scope_refused.is_err() || scope_refused.unwrap().latest == BackupTurnState::NeedsReview
    );
    let after_scope = wallet.backup_policy_view(&session, &policy).unwrap();
    assert_eq!(after_scope.pending_original, after_lock.pending_original);
    assert_eq!(after_scope.selected_copy, after_lock.selected_copy);
    assert!(files(&destination) == before_scope);
    let disabled = wallet
        .disable_backup_policy(&session, &mut policy, [37; 32])
        .unwrap();
    assert!(!disabled.enabled);
    assert_eq!(disabled.pending_original, after_lock.pending_original);
    let before_disabled = files(&root.0);
    let stopped = wallet
        .backup_host_turn_with(
            &session,
            &mut policy,
            &mut records,
            None,
            &checker,
            &helpers,
            |_, _| panic!("disabled policy acquired factors"),
        )
        .unwrap();
    assert_eq!(stopped.latest, BackupTurnState::Disabled);
    assert_eq!(stopped.selected_copy, Some(successor.reference));
    assert!(files(&root.0) == before_disabled);
    wallet.close().unwrap();
}
