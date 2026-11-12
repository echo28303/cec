//! Normal-library protected copy history. No source-included application APIs,
//! helper, chain, provider, factor ceremony or financial actor is selected.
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
#[test]
fn ordinary_copy_records_postponement_reopens_and_display_is_pure_and_revocable() {
    let root = Scratch(std::env::temp_dir().join(format!(
        "cec-s03-copies-{}-{}",
        std::process::id(),
        hex::encode(cec_wallet::wallet_recovery_package::portable::random_package_id().unwrap())
    )));
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let directory = root.0.join("custody");
    let other_directory = root.0.join("other-custody");
    create(&directory, [1; 32]);
    create(&other_directory, [9; 32]);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let (mut other, other_session) = NativeWallet::begin_open(&other_directory, [9; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    assert!(wallet.open_copy_records(&other_session, current()).is_err());
    assert!(
        wallet
            .open_copy_records(
                &session,
                Credential::Password {
                    slot: [2; 16],
                    password: b"incorrect"
                }
            )
            .is_err()
    );
    let mut records = wallet.open_copy_records(&session, current()).unwrap();
    let independent = other.open_copy_records(&other_session, current()).unwrap();
    assert!(wallet.copy_list(&other_session, &records).is_err());
    assert!(other.copy_list(&other_session, &records).is_err());
    assert!(wallet.copy_list(&session, &independent).is_err());
    let empty = wallet.copy_list(&session, &records).unwrap();
    let postponed = wallet
        .postpone_copy_verification(&session, &mut records, [11; 32])
        .unwrap();
    assert_ne!(postponed, empty);
    assert!(postponed.postponed && postponed.copies.is_empty());
    let before = files(&root.0);
    for _ in 0..3 {
        assert_eq!(wallet.copy_list(&session, &records).unwrap(), postponed);
    }
    assert!(
        files(&root.0) == before,
        "copy display changed protected files"
    );
    // The original request is idempotent, including its original observation.
    assert_eq!(
        wallet
            .postpone_copy_verification(&session, &mut records, [11; 32])
            .unwrap(),
        postponed
    );
    wallet.close().unwrap();
    drop(records);
    let (mut reopened, reopened_session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let mut reopened_records = reopened
        .open_copy_records(&reopened_session, current())
        .unwrap();
    assert_eq!(
        reopened
            .copy_list(&reopened_session, &reopened_records)
            .unwrap(),
        postponed
    );
    reopened
        .lifecycle_handle()
        .notify(LifecycleEvent::ManualLock)
        .unwrap();
    assert!(
        reopened
            .copy_list(&reopened_session, &reopened_records)
            .is_err()
    );
    assert!(
        reopened
            .postpone_copy_verification(&reopened_session, &mut reopened_records, [12; 32])
            .is_err()
    );
    assert_eq!(
        other.copy_list(&other_session, &independent).unwrap(),
        empty
    );
    other.close().unwrap();
    reopened.close().unwrap();
}

#[path = "support/saved_copy_fixture.rs"]
mod saved_copy_fixture;

#[test]
#[ignore = "explicit compatible offline viewing helper selection; genuine normal-library saved v3 path"]
fn ordinary_library_genuine_saved_v3_receipt_reopens() {
    use cec_disclosure::{
        account_view::{self as view, ImportExpectations, PinnedHelpers},
        bounded_worker::PinnedSealWorker,
    };
    use cec_wallet::{
        native_session::{CopyCheckState, MaterialState, OpeningMethod},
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
    const MARKER: &str = "S03_ORDINARY_LIBRARY_PRIVATE_RECORD_MARKER";
    let root = Scratch(PathBuf::from("/dev/shm").join(format!(
        "cec-s03-library-{}-{}",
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
    let public = serde_json::to_string(&verified).unwrap();
    assert!(!public.contains(MARKER));
    assert!(!public.contains(directory.to_str().unwrap()));
    assert!(!format!("{records:?} {verified:?}").contains("private saved copy label"));
    let all = files(&directory);
    assert!(
        !all.values()
            .any(|bytes| bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()))
    );
    // Explicit refresh failure preserves every prior copy fact and exposes a
    // fresh problem, instead of returning a successful empty collection.
    let held_records = root.0.join("held-copy-records");
    fs::rename(directory.join("saved-copy-records-v1"), &held_records).unwrap();
    assert!(wallet.refresh_copy_records(&session, &mut records).is_err());
    let unavailable = wallet.copy_list(&session, &records).unwrap();
    assert_eq!(unavailable.copies, verified.copies);
    assert_ne!(unavailable.refresh, verified.refresh);
    fs::rename(&held_records, directory.join("saved-copy-records-v1")).unwrap();
    wallet.refresh_copy_records(&session, &mut records).unwrap();
    assert_eq!(wallet.copy_list(&session, &records).unwrap(), verified);
    let before = files(&directory);
    let saved_bytes = fs::read(&saved).unwrap();
    for _ in 0..3 {
        assert_eq!(wallet.copy_list(&session, &records).unwrap(), verified);
    }
    assert!(files(&directory) == before);
    assert!(fs::read(&saved).unwrap() == saved_bytes);
    // Material acquisition returns after Lock. The late private result and
    // any new success publication are denied; the durable original stays.
    let lifecycle = wallet.lifecycle_handle();
    assert!(
        wallet
            .verify_saved_copy_with(
                &session,
                &mut records,
                [17; 32],
                [20; 32],
                &checker,
                &helpers,
                |_, check| {
                    check()?;
                    lifecycle.notify(LifecycleEvent::ManualLock).unwrap();
                    Ok(material())
                }
            )
            .is_err()
    );
    assert!(wallet.copy_list(&session, &records).is_err());
    assert!(files(&directory) == before);
    assert!(fs::read(&saved).unwrap() == saved_bytes);
    wallet.close().unwrap();
    drop(personal);
    drop(records);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let records = wallet.open_copy_records(&session, current()).unwrap();
    assert_eq!(wallet.copy_list(&session, &records).unwrap(), verified);
    wallet.close().unwrap();
}
