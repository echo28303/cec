//! Genuine ordinary-library manual-file synchronization. No financial runtime,
//! provider, signer, chain, reservation, proof or dispatch is started.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_disclosure::{
    account_view::{self as view, ImportExpectations, PinnedHelpers},
    bounded_worker::PinnedSealWorker,
};
use cec_wallet::{
    native_restore_staging::{RestoreExpectations, RestoreOpening, StagedRestore},
    native_session::{LifecycleEvent, NativeWallet, PersonalRecords, PersonalValueView, Session},
    personal_records::{
        Appearance, BatchTemplateLeg, ContactProvenance, PersonalAccount, PersonalMutation,
        PersonalResolution, PersonalValue,
    },
    personal_sync::{PersonalSync, SyncView},
    pndr_api::{PaymentLeg, Quote, QuoteLeg, ServiceAllowance},
    pndr_recovery_kit::ArchiveWorkerPin,
    protected_setup::{Credential, ImportedAccountApproval, ProtectedSetup, Protection},
    runtime_client::RuntimeClient,
    selected_spending,
    wallet_recovery_package::{
        IntendedCapture, OfflineChecker, RecoveryPreview,
        portable::{self, MethodDescriptor, MethodMaterial, PortablePlan},
    },
};
use cec_wallet_catalog::{ImportReceipt, ImportedIdentity};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

#[path = "support/saved_copy_fixture.rs"]
mod saved_copy_fixture;
type Id = [u8; 32];
const CONTACT: Id = [10; 32];
const DELETED: Id = [11; 32];
const PREFERENCE: Id = [12; 32];
const MARKER: &str = "S08_PRIVATE_PERSONAL_CANARY";
const DESTINATION_PASSWORD: &[u8] = b"S08 independent destination protection";

fn current(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: [2; 16],
        password,
    }
}
fn destination_current() -> Credential<'static> {
    Credential::Password {
        slot: [7; 16],
        password: DESTINATION_PASSWORD,
    }
}
fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn private_write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, path: &Path, out: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                visit(root, &entry.path(), out);
            } else {
                assert!(entry.file_type().unwrap().is_file());
                out.insert(
                    entry.path().strip_prefix(root).unwrap().to_owned(),
                    fs::read(entry.path()).unwrap(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out);
    out
}
fn mutation(
    request: u8,
    record: Id,
    parent: Option<Id>,
    value: Option<PersonalValue>,
) -> PersonalMutation {
    PersonalMutation {
        request_id: [request; 32],
        record_id: record,
        expected_parent: parent,
        value,
    }
}
fn note(text: &str) -> PersonalValue {
    PersonalValue::Note {
        account: None,
        text: text.into(),
        categories: vec![],
    }
}
fn contact(name: &str) -> PersonalValue {
    PersonalValue::Contact {
        name: name.into(),
        recipient: {
            let mut id = [0; 32];
            id[0] = 7;
            id
        },
        identity: ImportedIdentity {
            owner: [9; 32],
            network: [1; 32],
            configuration: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        },
        provenance: ContactProvenance::UserEntered,
        additional_destinations: vec![],
        favorite: false,
        private_note: String::new(),
    }
}
fn revision(view: &SyncView, id: Id) -> Id {
    view.records
        .records
        .iter()
        .find(|r| r.id == id)
        .unwrap()
        .revision
}
fn has_note(view: &SyncView, id: Id, text: &str) -> bool {
    view.records.records.iter().any(|r| {
        r.id == id
            && matches!(&r.value,Some(PersonalValueView::Note {text:value,..}) if value==text)
    })
}
fn semantic(view: &SyncView) -> Vec<u8> {
    let mut records: Vec<_> = view
        .records
        .records
        .iter()
        .filter(|r| r.id != PREFERENCE)
        .collect();
    records.sort_by_key(|r| r.id);
    let mut conflicts: Vec<_> = view
        .conflicts
        .iter()
        .map(|c| {
            let mut heads: Vec<_> = c
                .heads
                .iter()
                .map(|h| (h.revision, serde_json::to_vec(&h.value).unwrap()))
                .collect();
            heads.sort();
            (c.record_id, heads)
        })
        .collect();
    conflicts.sort();
    serde_json::to_vec(&(records, conflicts)).unwrap()
}
fn enroll(wallet: &NativeWallet, session: &Session, records: &PersonalRecords) -> PersonalSync {
    let enrollment = wallet.preview_personal_sync(session, records).unwrap();
    let auth = wallet
        .approve(session, enrollment.authorization_preview())
        .unwrap();
    wallet
        .enable_personal_sync(session, records, &enrollment, &auth)
        .unwrap()
}
fn quote() -> Quote {
    Quote {
        admission: None,
        quote_id: "01".repeat(32),
        legs: vec![QuoteLeg {
            payment: PaymentLeg {
                root_hex: {
                    let mut id = [0; 32];
                    id[0] = 7;
                    hex::encode(id)
                },
                asset_hex: "03".repeat(32),
                amount: 41,
            },
            bundle_id_hex: "04".repeat(32),
            policy_commitment_hex: "05".repeat(32),
            bundle_generation: 1,
        }],
        reviewed_changes: None,
        sender_bundle_id_hex: "06".repeat(32),
        sender_policy_commitment_hex: "07".repeat(32),
        sender_bundle_generation: 1,
        network_hex: "16".repeat(32),
        config_hex: "17".repeat(32),
        profile_hex: "18".repeat(32),
        genesis_hex: "19".repeat(32),
        fee: 1,
        memo: "S08 frozen original exact terms".into(),
        request_id: None,
        valid_until: 100,
        service_allowance: ServiceAllowance::Covered,
    }
}
fn import_viewing(
    directory: &Path,
    id: Id,
    password: &[u8],
    viewing: &view::Content,
    root: &Path,
    checker: &OfflineChecker,
    helpers: &PinnedHelpers,
) -> ImportReceipt {
    let mut custody = ProtectedSetup::create(
        directory,
        id,
        Protection::Password {
            slot: [2; 16],
            password,
        },
        portable::random_package_id().unwrap(),
        portable::random_package_id().unwrap(),
        "ordinary account",
    )
    .unwrap();
    custody.allocate_initial_catalog(current(password)).unwrap();
    let recipient = custody.import_recipient(current(password)).unwrap();
    let offered = view::preview(viewing, &recipient).unwrap();
    let expected = ImportExpectations {
        owner: viewing.owner,
        context: viewing.context,
        content_digest: offered.content_digest,
    };
    let file = root.join(format!("view-{}.age", id[0]));
    view::protect(viewing, &recipient, &offered, helpers)
        .unwrap()
        .save_new(&file)
        .unwrap();
    let context = viewing.context;
    let approval = ImportedAccountApproval {
        request_id: [14; 32],
        destination: custody.import_destination().unwrap(),
        recipient: selected_spending::recipient_digest(&recipient),
        identity: ImportedIdentity {
            owner: viewing.owner,
            network: context.network,
            configuration: context.configuration,
            profile: context.profile,
            genesis: context.genesis,
        },
        origin: cec_wallet_catalog::ImportedOrigin::Viewing,
        authority_digest: expected.content_digest,
    };
    custody
        .import_viewing_saved(
            current(password),
            &file,
            &expected,
            &approval,
            checker,
            helpers,
        )
        .unwrap()
        .receipt()
        .clone()
}

struct SavedBackup {
    file: PathBuf,
    plan: PortablePlan,
    intended: IntendedCapture,
    preview: RecoveryPreview,
    password: Zeroizing<Vec<u8>>,
}
impl SavedBackup {
    fn restore_expectations(&self) -> RestoreExpectations {
        let raw = fs::read(&self.file).unwrap();
        RestoreExpectations::new(
            self.plan.clone(),
            self.intended.clone(),
            self.preview.clone(),
            Sha256::digest(&raw).into(),
            raw.len() as u64,
        )
        .unwrap()
    }
}
fn save_capture(
    wallet: &mut NativeWallet,
    session: &Session,
    password: &[u8],
    root: &Path,
    name: &str,
    checker: &OfflineChecker,
    helpers: &PinnedHelpers,
) -> SavedBackup {
    let mut records = wallet
        .open_copy_records(session, current(password))
        .unwrap();
    let plan = PortablePlan::new(
        portable::random_package_id().unwrap(),
        vec![MethodDescriptor::password([3; 16]).unwrap()],
    )
    .unwrap();
    let file = root.join(format!("{name}.cecrp"));
    let action = wallet
        .prepare_composed_recovery(
            session,
            current(password),
            None,
            plan.clone(),
            &file,
            checker,
            helpers,
        )
        .unwrap();
    let preview = action.recovery_preview().clone();
    let intended = action.intended_capture().clone();
    let record_id = portable::random_package_id().unwrap();
    let operation = portable::random_package_id().unwrap();
    wallet
        .register_saved_copy(
            session,
            &mut records,
            &action,
            record_id,
            operation,
            "S08 private saved copy",
        )
        .unwrap();
    let package_password = Zeroizing::new(portable::random_package_id().unwrap().to_vec());
    wallet
        .export_saved_copy_composed(
            session,
            &mut records,
            operation,
            action,
            current(password),
            None,
            checker,
            helpers,
            |_, _, check| {
                check()?;
                Ok(vec![MethodMaterial::Password {
                    slot: [3; 16],
                    password: package_password.clone(),
                }])
            },
        )
        .unwrap();
    SavedBackup {
        file,
        plan,
        intended,
        preview,
        password: package_password,
    }
}
fn save_backup(
    wallet: &mut NativeWallet,
    session: &Session,
    password: &[u8],
    root: &Path,
    name: &str,
    checker: &OfflineChecker,
    helpers: &PinnedHelpers,
) -> (PathBuf, RestoreExpectations, Zeroizing<Vec<u8>>) {
    let saved = save_capture(wallet, session, password, root, name, checker, helpers);
    let expected = saved.restore_expectations();
    (saved.file, expected, saved.password)
}
fn stage(
    parent: &Path,
    id: Id,
    operation: Id,
    file: &Path,
    expected: RestoreExpectations,
    password: Zeroizing<Vec<u8>>,
    checker: &OfflineChecker,
    helpers: &PinnedHelpers,
) -> StagedRestore {
    mkdir(parent);
    let path = parent.join("custody");
    let prepared = RestoreOpening::begin(&path, id, operation)
        .unwrap()
        .prepare_saved(
            file,
            expected,
            MethodMaterial::Password {
                slot: [3; 16],
                password,
            },
            checker,
            helpers,
        )
        .unwrap();
    assert!(
        prepared
            .native_consent([7; 16])
            .unwrap()
            .capture
            .personal
            .is_some()
    );
    prepared
        .confirm_password([7; 16], DESTINATION_PASSWORD)
        .unwrap()
}
fn destination_sync(staged: &mut StagedRestore) -> PersonalSync {
    staged
        .open_personal_sync(destination_current(), |_consent| true)
        .unwrap()
}
fn reopen_stage(
    parent: &Path,
    id: Id,
    operation: Id,
    checker: &OfflineChecker,
    helpers: &PinnedHelpers,
) -> StagedRestore {
    RestoreOpening::begin(&parent.join("custody"), id, operation)
        .unwrap()
        .open_password([7; 16], DESTINATION_PASSWORD, checker, helpers)
        .unwrap()
}
fn exchange(source: &mut PersonalSync, destination: &mut PersonalSync, bundle: u8, path: &Path) {
    source.export_file([bundle; 32], path).unwrap();
    let preview = destination.preview_file(path).unwrap();
    destination.apply(&preview).unwrap();
}

fn pinned_fixture(root: &Path) -> (PinnedHelpers, OfflineChecker, view::Content) {
    let (crypto, ch) = saved_copy_fixture::helper(
        root,
        "CEC_S01_VIEW_CRYPTO",
        "crypto",
        "fac7d62ade7da8f23c7db5129b3012428d7752a18a989c12c41244ed92bc9867",
    );
    let (scopes, sh) = saved_copy_fixture::helper(
        root,
        "CEC_S01_VIEW_SCOPES",
        "scopes",
        "b0a40c9d67dd3d581bb8d594a2b7ef4e7eeb2104c2a5067ddd42af34ba9cc6a0",
    );
    let (fixture, fh) = saved_copy_fixture::helper(
        root,
        "CEC_S01_ND1_FIXTURE",
        "nd1",
        "be88fe429884c62b034a5137648372b05187e331650493d880d2e348503b61b3",
    );
    let helpers = PinnedHelpers::pin(&crypto, ch, &scopes, sh).unwrap();
    let worker =
        PinnedSealWorker::pin(&fixture, fh).unwrap_or_else(|_| panic!("S08_ND1_PIN_REFUSED"));
    let checker = OfflineChecker {
        worker: ArchiveWorkerPin {
            path: root.join("unused"),
            sha256: [0; 32],
        },
        workspace: root.to_owned(),
    };
    let viewing = saved_copy_fixture::content(&worker);
    (helpers, checker, viewing)
}

#[test]
#[ignore = "explicit pinned offline helpers; protected template sync and saved FullWallet"]
fn genuine_batch_template_sync_and_saved_full_wallet_application() {
    const TEMPLATE: Id = [80; 32];
    const RETAINED: Id = [81; 32];
    const TEMPLATE_MARKER: &str = "S04_PRIVATE_BATCH_TEMPLATE_CANARY";
    let root = PathBuf::from(std::env::var_os("CEC_S04_METADATA_ROOT").unwrap());
    assert!(root.is_absolute());
    mkdir(&root);
    let (helpers, checker, viewing) = pinned_fixture(&root);
    let source_password = Zeroizing::new(portable::random_package_id().unwrap());
    let foreign_password = Zeroizing::new(portable::random_package_id().unwrap());
    let source = root.join("source");
    let foreign = root.join("foreign");
    let source_receipt = import_viewing(
        &source,
        [1; 32],
        source_password.as_slice(),
        &viewing,
        &root,
        &checker,
        &helpers,
    );
    let foreign_receipt = import_viewing(
        &foreign,
        [2; 32],
        foreign_password.as_slice(),
        &viewing,
        &root,
        &checker,
        &helpers,
    );
    assert!(source_receipt.command.metadata.identity == foreign_receipt.command.metadata.identity);
    assert!(source_receipt.command.scope != foreign_receipt.command.scope);

    let account = PersonalAccount::Imported {
        receipt: source_receipt,
    };
    let legs = vec![
        BatchTemplateLeg {
            recipient: viewing.deliveries[0].contact_root,
            asset: [4; 32],
            amount: Some(u64::MAX),
        },
        BatchTemplateLeg {
            recipient: viewing.deliveries[1].contact_root,
            asset: [3; 32],
            amount: None,
        },
    ];
    let template = |name: &str| PersonalValue::BatchTemplate {
        account: account.clone(),
        name: name.into(),
        legs: legs.clone(),
    };
    let source_current = || current(source_password.as_slice());
    let open_source = || {
        NativeWallet::begin_open(&source, [1; 32])
            .unwrap()
            .open_methods(source_current())
            .unwrap()
    };
    let (mut wallet, session) = open_source();
    drop(
        wallet
            .open_copy_records(&session, source_current())
            .unwrap(),
    );
    drop(
        wallet
            .open_personal_records(&session, source_current())
            .unwrap(),
    );
    wallet.close().unwrap();
    // Fixture-only earlier closed cut. It will be opened only at the original
    // logical path, after the source session has closed and its files are held.
    let earlier = root.join("earlier");
    mkdir(&earlier);
    for (relative, bytes) in files(&source) {
        let path = earlier.join(relative);
        fs::DirBuilder::new()
            .mode(0o700)
            .recursive(true)
            .create(path.parent().unwrap())
            .unwrap();
        private_write(&path, &bytes);
    }

    let (mut wallet, session) = open_source();
    let records = wallet
        .open_personal_records(&session, source_current())
        .unwrap();
    let common_view = wallet
        .mutate_personal_records(
            &session,
            &records,
            &mutation(80, TEMPLATE, None, Some(template(TEMPLATE_MARKER))),
        )
        .unwrap();
    let parent = common_view.records[0].revision;
    match common_view.records[0].value.as_ref().unwrap() {
        PersonalValueView::BatchTemplate {
            name,
            legs: projected,
            ..
        } => {
            assert_eq!(name, TEMPLATE_MARKER);
            assert_eq!(projected.len(), legs.len());
            for (shown, leg) in projected.iter().zip(&legs) {
                assert_eq!(shown.recipient, hex::encode(leg.recipient));
                assert_eq!(shown.asset, hex::encode(leg.asset));
                assert_eq!(shown.amount, leg.amount.map(|amount| amount.to_string()));
            }
        }
        _ => panic!("protected batch template missing"),
    }
    let (file, expected, password) = save_backup(
        &mut wallet,
        &session,
        source_password.as_slice(),
        &root,
        "common",
        &checker,
        &helpers,
    );
    let staged_dir = root.join("destination");
    let mut staged = stage(
        &staged_dir,
        [70; 32],
        [71; 32],
        &file,
        expected,
        password,
        &checker,
        &helpers,
    );
    assert_eq!(staged.personal_records().unwrap(), common_view);
    let progress = staged.progress().unwrap();
    assert!(!progress.current_catalog_established);
    assert!(progress.rows.iter().all(|row| !row.financially_usable));
    let mut a = enroll(&wallet, &session, &records);
    assert!(
        staged
            .open_personal_sync(destination_current(), |_| false)
            .is_err()
    );
    let mut b = destination_sync(&mut staged);
    assert_eq!(b.acquire().unwrap().records, common_view);

    let source_branch = mutation(
        82,
        TEMPLATE,
        Some(parent),
        Some(template("source template edit")),
    );
    let staged_branch = mutation(
        83,
        TEMPLATE,
        Some(parent),
        Some(template("staged template edit")),
    );
    a.mutate(&source_branch).unwrap();
    b.mutate(&staged_branch).unwrap();
    let ab = root.join("template-a-b.sync");
    exchange(&mut a, &mut b, 30, &ab);
    exchange(&mut b, &mut a, 31, &root.join("template-b-a.sync"));
    let conflict = a.acquire().unwrap();
    assert_eq!(semantic(&conflict), semantic(&b.acquire().unwrap()));
    assert!(conflict.records.records[0].conflicted && conflict.records.records[0].value.is_none());
    let heads = &conflict.conflicts[0].heads;
    assert_eq!(heads.len(), 2);
    assert!(
        heads
            .iter()
            .all(|head| matches!(&head.value, Some(PersonalValueView::BatchTemplate { .. })))
    );
    let stale = mutation(84, TEMPLATE, Some(parent), Some(template("stale branch")));
    assert!(matches!(
        a.mutate(&stale),
        Err(cec_wallet::WalletError::PersonalConflict)
    ));
    a.resolve(&PersonalResolution {
        request_id: [85; 32],
        record_id: TEMPLATE,
        expected_heads: heads.iter().map(|head| head.revision).collect(),
        value: None,
    })
    .unwrap();
    a.mutate(&mutation(
        86,
        RETAINED,
        None,
        Some(template(TEMPLATE_MARKER)),
    ))
    .unwrap();
    exchange(&mut a, &mut b, 32, &root.join("template-resolved.sync"));
    let prior = b.preview_file(&ab).unwrap();
    b.apply(&prior).unwrap();
    let synced = b.acquire().unwrap();
    assert!(synced.conflicts.is_empty());
    assert!(synced.records.records[0].value.is_none());
    assert!(matches!(
        b.mutate(&mutation(
            87,
            TEMPLATE,
            Some(synced.records.records[0].revision),
            Some(template("resurrection"))
        )),
        Err(cec_wallet::WalletError::PersonalConflict)
    ));
    assert!(matches!(
        synced.records.records[1].value,
        Some(PersonalValueView::BatchTemplate { .. })
    ));
    assert_eq!(staged.personal_records().unwrap(), common_view);

    let saved = save_capture(
        &mut wallet,
        &session,
        source_password.as_slice(),
        &root,
        "resolved",
        &checker,
        &helpers,
    );
    for path in [&ab, &saved.file] {
        assert!(
            !fs::read(path)
                .unwrap()
                .windows(TEMPLATE_MARKER.len())
                .any(|window| window == TEMPLATE_MARKER.as_bytes())
        );
    }
    drop(b);
    drop(staged);
    drop(a);
    let final_view = wallet.personal_records(&session, &records).unwrap();
    drop(records);
    wallet.close().unwrap();
    fs::rename(&source, root.join("held-source")).unwrap();

    // Source custody is absent at its original location while the saved
    // encrypted file is opened through the owning verifier.
    let inactive = portable::import_file_with_imports(
        &saved.file,
        &saved.plan,
        MethodMaterial::Password {
            slot: [3; 16],
            password: saved.password,
        },
        &saved.intended,
        &saved.preview,
        &checker,
        &helpers,
    )
    .unwrap();
    assert_eq!(inactive.status(), "INACTIVE_IMPORT");

    let (mut other, other_session) = NativeWallet::begin_open(&foreign, [2; 32])
        .unwrap()
        .open_methods(current(foreign_password.as_slice()))
        .unwrap();
    let other_records = other
        .open_personal_records(&other_session, current(foreign_password.as_slice()))
        .unwrap();
    let other_sync = enroll(&other, &other_session, &other_records);
    let before_refusal = files(&foreign);
    assert!(other_sync.preview_file(&ab).is_err());
    assert!(
        other
            .preview_personal_application(&other_session, &other_records, &inactive)
            .is_err()
    );
    assert_eq!(files(&foreign), before_refusal);
    drop(other_sync);
    drop(other_records);
    other.close().unwrap();

    fs::rename(earlier, &source).unwrap();
    let (mut original, session) = open_source();
    let records = original
        .open_personal_records(&session, source_current())
        .unwrap();
    assert!(
        original
            .personal_records(&session, &records)
            .unwrap()
            .records
            .is_empty()
    );
    let application = original
        .preview_personal_application(&session, &records, &inactive)
        .unwrap();
    let authorization = original
        .approve(&session, application.authorization_preview())
        .unwrap();
    let applied = original
        .apply_personal_records(&session, &records, &application, &authorization)
        .unwrap();
    assert_eq!(applied.view(), &final_view);
    assert_eq!(
        original.personal_records(&session, &records).unwrap(),
        final_view
    );
    drop(records);
    original.close().unwrap();
}

#[test]
#[ignore = "explicit pinned offline helpers; genuine saved FullWallet and source-denied cold child"]
fn genuine_same_original_personal_sync_and_cold_reopen() {
    let root =
        PathBuf::from(std::env::var_os("CEC_S08_ROOT").expect("explicit private fixture root"));
    assert!(!root.exists());
    mkdir(&root);
    let (helpers, checker, viewing) = pinned_fixture(&root);
    let source_password = Zeroizing::new(portable::random_package_id().unwrap());
    let foreign_password = Zeroizing::new(portable::random_package_id().unwrap());
    let source = root.join("source");
    let foreign = root.join("foreign");
    import_viewing(
        &source,
        [1; 32],
        source_password.as_slice(),
        &viewing,
        &root,
        &checker,
        &helpers,
    );
    import_viewing(
        &foreign,
        [2; 32],
        foreign_password.as_slice(),
        &viewing,
        &root,
        &checker,
        &helpers,
    );
    let (mut wallet, session) = NativeWallet::begin_open(&source, [1; 32])
        .unwrap()
        .open_methods(current(source_password.as_slice()))
        .unwrap();
    // Initialization changes custody generation once. Complete it before all
    // session-bound personal/sync handles and before the common saved cut.
    drop(
        wallet
            .open_copy_records(&session, current(source_password.as_slice()))
            .unwrap(),
    );
    drop(
        wallet
            .open_personal_records(&session, current(source_password.as_slice()))
            .unwrap(),
    );
    let records = wallet
        .open_personal_records(&session, current(source_password.as_slice()))
        .unwrap();
    for edit in [
        mutation(10, CONTACT, None, Some(contact("common contact"))),
        mutation(11, DELETED, None, Some(note("common deletable note"))),
        mutation(
            12,
            PREFERENCE,
            None,
            Some(PersonalValue::Preference {
                appearance: Appearance::Dark,
            }),
        ),
    ] {
        wallet
            .mutate_personal_records(&session, &records, &edit)
            .unwrap();
    }
    let (saved, expected, package_password) = save_backup(
        &mut wallet,
        &session,
        source_password.as_slice(),
        &root,
        "common",
        &checker,
        &helpers,
    );
    let mut staged = stage(
        &root.join("destination"),
        [70; 32],
        [71; 32],
        &saved,
        expected,
        package_password,
        &checker,
        &helpers,
    );
    let immutable_capture = staged.personal_records().unwrap();
    let immutable_progress = serde_json::to_vec(&staged.progress().unwrap()).unwrap();
    assert!(!staged.progress().unwrap().current_catalog_established);
    assert!(
        staged
            .progress()
            .unwrap()
            .rows
            .iter()
            .all(|row| !row.financially_usable)
    );
    let mut a = enroll(&wallet, &session, &records);
    assert!(
        staged
            .open_personal_sync(destination_current(), |_| false)
            .is_err()
    );
    let mut b = destination_sync(&mut staged);
    let initial = a.acquire().unwrap();
    let parent = revision(&initial, CONTACT);
    let delete_parent = revision(&initial, DELETED);
    let intent = root.join("financial-original");
    mkdir(&intent);
    let client = RuntimeClient::open(&root.join("absent-financial.sock"), &intent).unwrap();
    let frozen_quote = quote();
    assert!(frozen_quote.valid());
    let retained = client
        .retain_contact_confirmation("11".repeat(16), frozen_quote)
        .unwrap();
    let request_file = client.request_file(&retained).unwrap();
    assert_eq!(
        fs::metadata(&request_file).unwrap().permissions().mode() & 0o077,
        0
    );
    let original_request = fs::read(&request_file).unwrap();
    let original_intent = files(&intent);
    a.mutate(&mutation(20, [20; 32], None, Some(note(MARKER))))
        .unwrap();
    b.mutate(&mutation(
        21,
        [21; 32],
        None,
        Some(PersonalValue::Category {
            name: "independent destination category".into(),
        }),
    ))
    .unwrap();
    let ab = root.join("a-b.sync");
    a.export_file([30; 32], &ab).unwrap();
    let stale_destination = b.preview_file(&ab).unwrap();
    b.mutate(&mutation(
        22,
        [22; 32],
        None,
        Some(note("destination changed after preview")),
    ))
    .unwrap();
    let changed_destination = files(&root.join("destination"));
    assert!(b.apply(&stale_destination).is_err());
    assert!(files(&root.join("destination")) == changed_destination);
    let refreshed = b.preview_file(&ab).unwrap();
    b.apply(&refreshed).unwrap();
    assert!(has_note(
        &b.acquire().unwrap(),
        [22; 32],
        "destination changed after preview"
    ));
    let ba = root.join("b-a.sync");
    exchange(&mut b, &mut a, 31, &ba);
    assert_eq!(
        semantic(&a.acquire().unwrap()),
        semantic(&b.acquire().unwrap())
    );
    assert!(has_note(&b.acquire().unwrap(), [20; 32], MARKER));
    assert!(a.acquire().unwrap().records.records.iter().any(|r|r.id==[21;32] && matches!(&r.value,Some(PersonalValueView::Category {name}) if name=="independent destination category")));
    let replay_before = b.acquire().unwrap().summary;
    let replay = b.preview_file(&ab).unwrap();
    b.apply(&replay).unwrap();
    assert_eq!(b.acquire().unwrap().summary, replay_before);
    let retry = root.join("retry.sync");
    a.retry_export([30; 32], &retry).unwrap();
    assert_eq!(fs::read(&retry).unwrap(), fs::read(&ab).unwrap());
    // Independently authenticated foreign root holds the exact same genuine
    // viewing owner/context but cannot decrypt or apply this wallet's group.
    let (mut foreign_wallet, foreign_session) = NativeWallet::begin_open(&foreign, [2; 32])
        .unwrap()
        .open_methods(current(foreign_password.as_slice()))
        .unwrap();
    drop(
        foreign_wallet
            .open_personal_records(&foreign_session, current(foreign_password.as_slice()))
            .unwrap(),
    );
    let foreign_records = foreign_wallet
        .open_personal_records(&foreign_session, current(foreign_password.as_slice()))
        .unwrap();
    let foreign_sync = enroll(&foreign_wallet, &foreign_session, &foreign_records);
    let foreign_before = files(&foreign);
    assert!(foreign_sync.preview_file(&ab).is_err());
    assert_eq!(files(&foreign), foreign_before);
    assert!(
        wallet
            .preview_personal_sync(&session, &foreign_records)
            .is_err()
    );
    let raw = fs::read(&ab).unwrap();
    for (name, bytes) in [
        ("truncated", raw[..raw.len() - 1].to_vec()),
        ("trailing", [raw.as_slice(), &[0]].concat()),
        ("altered", {
            let mut value = raw.clone();
            let index = value.len() / 2;
            value[index] ^= 1;
            value
        }),
    ] {
        let file = root.join(name);
        private_write(&file, &bytes);
        let before = files(&root.join("destination"));
        assert!(b.preview_file(&file).is_err());
        assert_eq!(files(&root.join("destination")), before);
    }
    assert!(!raw.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));
    // Concurrent permitted contact-name edits keep the original recipient.
    a.mutate(&mutation(
        40,
        CONTACT,
        Some(parent),
        Some(contact("contact name A")),
    ))
    .unwrap();
    b.mutate(&mutation(
        41,
        CONTACT,
        Some(parent),
        Some(contact("contact name B")),
    ))
    .unwrap();
    a.mutate(&mutation(42, DELETED, Some(delete_parent), None))
        .unwrap();
    b.mutate(&mutation(
        43,
        DELETED,
        Some(delete_parent),
        Some(note("concurrent deleted alternative")),
    ))
    .unwrap();
    b.mutate(&mutation(
        44,
        [44; 32],
        None,
        Some(note("independent record alongside conflict")),
    ))
    .unwrap();
    let stale_branch = root.join("stale-branch.sync");
    b.export_file([45; 32], &stale_branch).unwrap();
    let branch_a = root.join("branch-a.sync");
    a.export_file([46; 32], &branch_a).unwrap();
    let pb = b.preview_file(&branch_a).unwrap();
    b.apply(&pb).unwrap();
    let pa = a.preview_file(&stale_branch).unwrap();
    a.apply(&pa).unwrap();
    let av = a.acquire().unwrap();
    let bv = b.acquire().unwrap();
    assert_eq!(semantic(&av), semantic(&bv));
    assert!(has_note(
        &av,
        [44; 32],
        "independent record alongside conflict"
    ));
    assert_eq!(
        av.conflicts
            .iter()
            .find(|c| c.record_id == CONTACT)
            .unwrap()
            .heads
            .len(),
        2
    );
    let mut contact_names: Vec<_> = av
        .conflicts
        .iter()
        .find(|c| c.record_id == CONTACT)
        .unwrap()
        .heads
        .iter()
        .map(|h| match &h.value {
            Some(PersonalValueView::Contact {
                name, recipient, ..
            }) => {
                let mut target = [0; 32];
                target[0] = 7;
                assert_eq!(*recipient, target);
                name.as_str()
            }
            _ => panic!("S08_CONTACT_ALTERNATIVE_MISSING"),
        })
        .collect();
    contact_names.sort();
    assert_eq!(contact_names, vec!["contact name A", "contact name B"]);
    assert!(
        av.records
            .records
            .iter()
            .find(|r| r.id == DELETED)
            .unwrap()
            .value
            .is_none()
    );
    let cold_parent = root.join("destination");
    drop(b);
    drop(staged);
    cold(&root, &cold_parent, [70; 32], [71; 32], &bv, "unresolved");
    let mut staged = reopen_stage(&cold_parent, [70; 32], [71; 32], &checker, &helpers);
    let mut b = destination_sync(&mut staged);
    // A real saved encrypted backup carries the complete unresolved branches,
    // tombstone and local preference through the owning current validators.
    let (backup, expectations, password) = save_backup(
        &mut wallet,
        &session,
        source_password.as_slice(),
        &root,
        "unresolved",
        &checker,
        &helpers,
    );
    let restored_parent = root.join("restored-unresolved");
    let mut restored = stage(
        &restored_parent,
        [72; 32],
        [73; 32],
        &backup,
        expectations,
        password,
        &checker,
        &helpers,
    );
    assert!(
        restored
            .personal_records()
            .unwrap()
            .records
            .iter()
            .any(|r| matches!(
                r.value,
                Some(PersonalValueView::Preference {
                    appearance: Appearance::Dark
                })
            ))
    );
    let mut restored_sync = destination_sync(&mut restored);
    assert_eq!(semantic(&restored_sync.acquire().unwrap()), semantic(&av));
    let stale = restored_sync.preview_file(&stale_branch).unwrap();
    restored_sync.apply(&stale).unwrap();
    assert!(
        restored_sync
            .acquire()
            .unwrap()
            .records
            .records
            .iter()
            .find(|r| r.id == DELETED)
            .unwrap()
            .value
            .is_none()
    );
    let recovered_unresolved_cut = restored_sync.acquire().unwrap();
    drop(restored_sync);
    drop(restored);
    cold(
        &root,
        &restored_parent,
        [72; 32],
        [73; 32],
        &recovered_unresolved_cut,
        "backup-unresolved",
    );
    let heads = av
        .conflicts
        .iter()
        .find(|c| c.record_id == CONTACT)
        .unwrap()
        .heads
        .iter()
        .map(|h| h.revision)
        .collect::<Vec<_>>();
    let resolution = PersonalResolution {
        request_id: [50; 32],
        record_id: CONTACT,
        expected_heads: heads.clone(),
        value: Some(contact("resolved contact name")),
    };
    let mut stale_resolution = resolution.clone();
    stale_resolution.request_id = [51; 32];
    stale_resolution.expected_heads.pop();
    let unchanged = a.acquire().unwrap().summary;
    assert!(a.resolve(&stale_resolution).is_err());
    assert_eq!(a.acquire().unwrap().summary, unchanged);
    a.resolve(&resolution).unwrap();
    let deleted_heads = av
        .conflicts
        .iter()
        .find(|c| c.record_id == DELETED)
        .unwrap()
        .heads
        .iter()
        .map(|h| h.revision)
        .collect();
    a.resolve(&PersonalResolution {
        request_id: [52; 32],
        record_id: DELETED,
        expected_heads: deleted_heads,
        value: None,
    })
    .unwrap();
    a.mutate(&mutation(
        53,
        [53; 32],
        None,
        Some(note("deliberately recreated under fresh identity")),
    ))
    .unwrap();
    let resolved = root.join("resolved.sync");
    exchange(&mut a, &mut b, 54, &resolved);
    let resolved_cut = b.acquire().unwrap();
    assert!(resolved_cut.conflicts.is_empty());
    let stale = b.preview_file(&stale_branch).unwrap();
    b.apply(&stale).unwrap();
    assert!(b.acquire().unwrap().conflicts.is_empty());
    assert_eq!(
        semantic(&a.acquire().unwrap()),
        semantic(&b.acquire().unwrap())
    );
    // A post-common local-only edit never enters the transported history.
    wallet
        .mutate_personal_records(
            &session,
            &records,
            &mutation(
                55,
                PREFERENCE,
                Some(revision(&a.acquire().unwrap(), PREFERENCE)),
                Some(PersonalValue::Preference {
                    appearance: Appearance::Light,
                }),
            ),
        )
        .unwrap();
    wallet.close().unwrap();
    assert!(a.acquire().is_err());
    let (mut wallet, session) = NativeWallet::begin_open(&source, [1; 32])
        .unwrap()
        .open_methods(current(source_password.as_slice()))
        .unwrap();
    let records = wallet
        .open_personal_records(&session, current(source_password.as_slice()))
        .unwrap();
    let mut a = enroll(&wallet, &session, &records);
    let local = root.join("local-preference.sync");
    exchange(&mut a, &mut b, 56, &local);
    assert!(
        b.acquire()
            .unwrap()
            .records
            .records
            .iter()
            .any(|r| r.id == PREFERENCE
                && matches!(
                    r.value,
                    Some(PersonalValueView::Preference {
                        appearance: Appearance::Dark
                    })
                ))
    );
    assert_eq!(staged.personal_records().unwrap(), immutable_capture);
    assert_eq!(
        serde_json::to_vec(&staged.progress().unwrap()).unwrap(),
        immutable_progress
    );
    let (backup, expectations, password) = save_backup(
        &mut wallet,
        &session,
        source_password.as_slice(),
        &root,
        "resolved",
        &checker,
        &helpers,
    );
    let resolved_parent = root.join("restored-resolved");
    let mut restored_resolved = stage(
        &resolved_parent,
        [74; 32],
        [75; 32],
        &backup,
        expectations,
        password,
        &checker,
        &helpers,
    );
    let mut restored_resolved_sync = destination_sync(&mut restored_resolved);
    let old = restored_resolved_sync.preview_file(&stale_branch).unwrap();
    restored_resolved_sync.apply(&old).unwrap();
    assert!(
        restored_resolved_sync
            .acquire()
            .unwrap()
            .conflicts
            .is_empty()
    );
    let recovered_resolved_cut = restored_resolved_sync.acquire().unwrap();
    drop(restored_resolved_sync);
    drop(restored_resolved);
    cold(
        &root,
        &resolved_parent,
        [74; 32],
        [75; 32],
        &recovered_resolved_cut,
        "backup-resolved",
    );
    let destination_resolved_cut = b.acquire().unwrap();
    drop(b);
    drop(staged);
    cold(
        &root,
        &cold_parent,
        [70; 32],
        [71; 32],
        &destination_resolved_cut,
        "resolved",
    );
    let mut staged = reopen_stage(&cold_parent, [70; 32], [71; 32], &checker, &helpers);
    let mut b = destination_sync(&mut staged);
    b.acquire().unwrap();
    assert_eq!(fs::read(&request_file).unwrap(), original_request);
    assert_eq!(files(&intent), original_intent);
    assert_eq!(
        serde_json::to_vec(client.load(retained.local_request_id()).unwrap().command()).unwrap(),
        serde_json::to_vec(retained.command()).unwrap()
    );
    assert!(!root.join("absent-financial.sock").exists());
    let display_before = files(&root.join("destination"));
    // Cached display still works with the entire custody directory temporarily
    // inaccessible at its authenticated path; explicit acquisition refuses.
    let custody_path = root.join("destination/custody");
    let held_path = root.join("destination/held-custody");
    fs::rename(&custody_path, &held_path).unwrap();
    assert!(b.cached().unwrap().is_some());
    assert!(b.acquire().is_err());
    fs::rename(&held_path, &custody_path).unwrap();
    for _ in 0..3 {
        assert!(b.cached().unwrap().is_some());
    }
    assert_eq!(files(&root.join("destination")), display_before);
    assert!(!format!("{:?}", b.acquire().unwrap()).contains(MARKER));
    let pending = b.preview_file(&resolved).unwrap();
    staged
        .lifecycle_handle()
        .notify(LifecycleEvent::ManualLock)
        .unwrap();
    let locked_before = files(&root.join("destination"));
    assert!(b.apply(&pending).is_err());
    assert!(b.acquire().is_err());
    assert!(b.cached().is_err());
    assert!(
        b.export_file([60; 32], &root.join("locked-output.sync"))
            .is_err()
    );
    assert!(!root.join("locked-output.sync").exists());
    assert_eq!(files(&root.join("destination")), locked_before);
    foreign_wallet.close().unwrap();
    wallet.close().unwrap();
}

fn cold(root: &Path, parent: &Path, id: Id, operation: Id, expected: &SyncView, label: &str) {
    use std::{
        os::unix::process::CommandExt,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    private_write(
        &parent.join("cold-expected"),
        &Sha256::digest(semantic(expected)),
    );
    let executable = std::env::current_exe().unwrap();
    let mut libraries = BTreeSet::new();
    for program in [
        &executable,
        &root.join("crypto"),
        &root.join("scopes"),
        Path::new("/usr/bin/bwrap"),
        Path::new("/bin/bash"),
    ] {
        let output = Command::new("/usr/bin/ldd")
            .env_clear()
            .arg(program)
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
            "--cap-drop",
            "ALL",
            "--clearenv",
            "--tmpfs",
            "/",
            "--tmpfs",
            "/tmp",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--perms",
            "0700",
            "--dir",
            "/runtime",
            "--perms",
            "0700",
            "--dir",
            "/scratch",
        ]);
    for library in libraries {
        command
            .arg("--ro-bind")
            .arg(fs::canonicalize(&library).unwrap())
            .arg(library);
    }
    for (source, target) in [
        (executable, PathBuf::from("/runtime/test")),
        (root.join("crypto"), PathBuf::from("/runtime/crypto")),
        (root.join("scopes"), PathBuf::from("/runtime/scopes")),
        (
            PathBuf::from("/usr/bin/bwrap"),
            PathBuf::from("/usr/bin/bwrap"),
        ),
        (PathBuf::from("/usr/bin/ldd"), PathBuf::from("/usr/bin/ldd")),
        (PathBuf::from("/bin/bash"), PathBuf::from("/bin/bash")),
    ] {
        command.arg("--ro-bind").arg(source).arg(target);
    }
    command.arg("--bind").arg(parent).arg(parent);
    command
        .args(["--setenv", "CEC_S08_DESTINATION"])
        .arg(parent)
        .args(["--setenv", "CEC_S08_ID"])
        .arg(id[0].to_string())
        .args(["--setenv", "CEC_S08_OPERATION"])
        .arg(operation[0].to_string())
        .args([
            "--chdir",
            "/scratch",
            "--",
            "/runtime/test",
            "source_denied_personal_sync_cold_child",
            "--exact",
            "--ignored",
            "--test-threads=1",
        ]);
    unsafe {
        command.pre_exec(|| {
            if libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let before = files(parent);
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("S08_COLD_TIMEOUT");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    if !output.status.success() {
        private_write(&root.join(format!("cold-{label}.stdout")), &output.stdout);
        private_write(&root.join(format!("cold-{label}.stderr")), &output.stderr);
    }
    assert!(output.status.success(), "S08_SOURCE_DENIED_CHILD_FAILED");
    assert!(
        output
            .stdout
            .windows(b"1 passed; 0 failed".len())
            .any(|v| v == b"1 passed; 0 failed")
    );
    assert_eq!(
        files(parent),
        before,
        "cold acquisition mutated protected state"
    );
}

#[test]
#[ignore = "only parent-created source-denied destination sandbox"]
fn source_denied_personal_sync_cold_child() {
    assert!(
        !Path::new("/media").exists()
            && !Path::new("/home").exists()
            && !Path::new("/input").exists()
            && !Path::new("/trust").exists()
    );
    let parent = PathBuf::from(std::env::var_os("CEC_S08_DESTINATION").unwrap());
    assert!(!parent.parent().unwrap().join("source").exists());
    assert!(!parent.parent().unwrap().join("foreign").exists());
    assert!(!parent.parent().unwrap().join("common.cecrp").exists());
    let id = [std::env::var("CEC_S08_ID").unwrap().parse::<u8>().unwrap(); 32];
    let operation = [std::env::var("CEC_S08_OPERATION")
        .unwrap()
        .parse::<u8>()
        .unwrap(); 32];
    let helpers = PinnedHelpers::pin(
        Path::new("/runtime/crypto"),
        hex::decode("fac7d62ade7da8f23c7db5129b3012428d7752a18a989c12c41244ed92bc9867")
            .unwrap()
            .try_into()
            .unwrap(),
        Path::new("/runtime/scopes"),
        hex::decode("b0a40c9d67dd3d581bb8d594a2b7ef4e7eeb2104c2a5067ddd42af34ba9cc6a0")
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
    let target = parent.join("custody");
    assert!(
        RestoreOpening::begin(&target, id, operation)
            .unwrap()
            .open_password([7; 16], b"incorrect", &checker, &helpers)
            .is_err()
    );
    let mut staged = RestoreOpening::begin(&target, id, operation)
        .unwrap()
        .open_password([7; 16], DESTINATION_PASSWORD, &checker, &helpers)
        .unwrap();
    assert!(staged.progress().unwrap().activation_pending);
    assert!(!staged.progress().unwrap().current_catalog_established);
    let mut sync = destination_sync(&mut staged);
    let acquired = sync.acquire().unwrap();
    assert_eq!(
        Sha256::digest(semantic(&acquired)).as_slice(),
        fs::read(parent.join("cold-expected")).unwrap().as_slice()
    );
    assert!(has_note(&acquired, [20; 32], MARKER));
    let before = files(&parent);
    for _ in 0..3 {
        assert!(sync.cached().unwrap().is_some());
    }
    assert_eq!(files(&parent), before);
    staged
        .lifecycle_handle()
        .notify(LifecycleEvent::ManualLock)
        .unwrap();
    assert!(sync.acquire().is_err());
    assert!(sync.cached().is_err());
    assert_eq!(files(&parent), before);
}
