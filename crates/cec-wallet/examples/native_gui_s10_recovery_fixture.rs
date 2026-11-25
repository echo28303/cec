//! Offline setup and independent reads for the ordinary S10 desktop journey.
//! Setup makes a new local protected source. Only the actual app can produce
//! the backup under test, verify it, or stage the restored destination.
#![cfg(target_os = "linux")]

#[path = "../tests/support/saved_copy_fixture.rs"]
#[allow(dead_code)]
mod saved_copy_fixture;

use cec_disclosure::{
    account_view::{self, ImportExpectations, PinnedHelpers},
    bounded_worker::PinnedSealWorker,
};
use cec_wallet::{
    native_restore_staging::{RestoreMaterial, RestoreOpening, RestoreOrigin},
    native_session::{
        NativeWallet, PersonalRecords, PersonalRecordsView, PersonalValueView, RecoveryOrigin,
        Session,
    },
    personal_records::{PersonalMutation, PersonalValue, random_id},
    pndr_recovery_kit::ArchiveWorkerPin,
    protected_setup::{Credential, ImportedAccountApproval, ProtectedSetup, Protection},
    selected_spending,
    wallet_recovery_package::OfflineChecker,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{BufReader, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

type Id = [u8; 32];
const SOURCE_LABEL: &str = "Disposable recovery account";
const FIRST_NOTE: &str = "Disposable offline note, first revision";
const CAPTURED_NOTE: &str = "Disposable offline note, captured revision";
const LATER_NOTE: &str = "Disposable offline note, later revision";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SourceOpening {
    vault: Id,
    password_slot: [u8; 16],
}

impl SourceOpening {
    fn credential<'a>(&self, password: &'a [u8]) -> Credential<'a> {
        Credential::Password {
            slot: self.password_slot,
            password,
        }
    }
}

fn private_dir(path: &Path) {
    let meta = fs::symlink_metadata(path).expect("private directory required");
    assert!(path.is_absolute() && path.canonicalize().as_deref().ok() == Some(path));
    assert!(meta.is_dir() && meta.uid() == unsafe { libc::geteuid() });
    assert_eq!(meta.mode() & 0o777, 0o700);
}

fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}

fn write_private(path: &Path, bytes: &[u8]) {
    private_dir(path.parent().unwrap());
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}

fn read_private(path: &Path, maximum: u64) -> Zeroizing<Vec<u8>> {
    private_dir(path.parent().unwrap());
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .unwrap();
    let meta = file.metadata().unwrap();
    assert!(meta.is_file() && meta.nlink() == 1 && meta.uid() == unsafe { libc::geteuid() });
    assert_eq!(meta.mode() & 0o777, 0o600);
    let mut data = Zeroizing::new(Vec::new());
    file.take(maximum + 1).read_to_end(&mut data).unwrap();
    assert!(data.len() as u64 <= maximum);
    data
}

fn write_factor(path: &Path) {
    let entropy = Zeroizing::new(random_id().unwrap());
    let mut factor = Zeroizing::new([0u8; 65]);
    hex::encode_to_slice(&*entropy, &mut factor[..64]).unwrap();
    factor[64] = b'\n';
    write_private(path, &*factor);
}

fn read_factor(path: &Path) -> Zeroizing<Vec<u8>> {
    let mut factor = read_private(path, 65);
    assert!(factor.len() == 65 && factor.pop() == Some(b'\n'));
    assert!(factor.iter().all(u8::is_ascii_hexdigit));
    factor
}

fn digest(text: &str) -> Id {
    let mut value = [0; 32];
    hex::decode_to_slice(text, &mut value).expect("expected independent SHA-256");
    value
}

fn validators(scratch: &Path, roles: [&str; 6]) -> (OfflineChecker, PinnedHelpers) {
    private_dir(scratch);
    let [crypto, crypto_sha, scopes, scopes_sha, archive, archive_sha] = roles;
    let archive_hash = digest(archive_sha);
    PinnedSealWorker::pin(Path::new(archive), archive_hash)
        .unwrap_or_else(|_| panic!("archive helper pin refused"));
    let helpers = PinnedHelpers::pin(
        Path::new(crypto),
        digest(crypto_sha),
        Path::new(scopes),
        digest(scopes_sha),
    )
    .expect("view validator pins refused");
    (
        OfflineChecker {
            worker: ArchiveWorkerPin {
                path: archive.into(),
                sha256: archive_hash,
            },
            workspace: scratch.to_owned(),
        },
        helpers,
    )
}

fn note(text: &str) -> PersonalValue {
    PersonalValue::Note {
        account: None,
        text: text.into(),
        categories: vec![],
    }
}

fn write_record(
    wallet: &NativeWallet,
    session: &Session,
    personal: &PersonalRecords,
    record_id: Id,
    expected_parent: Option<Id>,
    value: Option<PersonalValue>,
) -> Id {
    wallet
        .mutate_personal_records(
            session,
            personal,
            &PersonalMutation {
                request_id: random_id().unwrap(),
                record_id,
                expected_parent,
                value,
            },
        )
        .expect("personal record mutation refused")
        .records
        .into_iter()
        .find(|row| row.id == record_id)
        .expect("selected personal record absent")
        .revision
}

fn setup(stage: &Path, args: &[String]) {
    private_dir(stage);
    assert!(fs::read_dir(stage).unwrap().next().is_none());
    let [
        crypto,
        crypto_sha,
        scopes,
        scopes_sha,
        nd1,
        nd1_sha,
        archive,
        archive_sha,
    ] = args
    else {
        panic!("setup requires crypto, scopes, ND1, archive and their SHA-256 pins");
    };
    let setup_only = stage.join("setup-only");
    mkdir(&setup_only);
    let (checker, helpers) = validators(
        &setup_only,
        [crypto, crypto_sha, scopes, scopes_sha, archive, archive_sha],
    );
    let worker = PinnedSealWorker::pin(Path::new(nd1), digest(nd1_sha))
        .unwrap_or_else(|_| panic!("ND1 helper pin refused"));
    let factors = stage.join("factors");
    mkdir(&factors);
    for name in ["source", "package", "destination"] {
        write_factor(&factors.join(name));
    }
    let source_password = read_factor(&factors.join("source"));
    let source = stage.join("source");
    let selection = SourceOpening {
        vault: random_id().unwrap(),
        password_slot: random_id().unwrap()[..16].try_into().unwrap(),
    };
    let current = || selection.credential(&source_password);
    let mut custody = ProtectedSetup::create(
        &source,
        selection.vault,
        Protection::Password {
            slot: selection.password_slot,
            password: &source_password,
        },
        random_id().unwrap(),
        random_id().unwrap(),
        SOURCE_LABEL,
    )
    .unwrap();
    custody.allocate_initial_catalog(current()).unwrap();
    let recipient = custody.import_recipient(current()).unwrap();
    let viewing = saved_copy_fixture::content(&worker);
    let preview = account_view::preview(&viewing, &recipient).unwrap();
    let expected = ImportExpectations {
        owner: viewing.owner,
        context: viewing.context,
        content_digest: preview.content_digest,
    };
    let approval = ImportedAccountApproval {
        request_id: random_id().unwrap(),
        destination: custody.import_destination().unwrap(),
        recipient: selected_spending::recipient_digest(&recipient),
        identity: cec_wallet_catalog::ImportedIdentity {
            owner: viewing.owner,
            network: viewing.context.network,
            configuration: viewing.context.configuration,
            profile: viewing.context.profile,
            genesis: viewing.context.genesis,
        },
        origin: cec_wallet_catalog::ImportedOrigin::Viewing,
        authority_digest: preview.content_digest,
    };
    let setup_input = setup_only.join("viewing-input.cecview");
    account_view::protect(&viewing, &recipient, &preview, &helpers)
        .unwrap()
        .save_new(&setup_input)
        .unwrap();
    custody
        .import_viewing_saved(
            current(),
            &setup_input,
            &expected,
            &approval,
            &checker,
            &helpers,
        )
        .expect("fixture viewing import refused");
    let context = viewing.context;
    write_private(
        &setup_only.join("selected-import-context.json"),
        &serde_json::to_vec(&[
            context.network,
            context.configuration,
            context.profile,
            context.genesis,
        ])
        .unwrap(),
    );
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&source, selection.vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    // Anchor both stores before attaching any personal capability or view.
    drop(wallet.open_personal_records(&session, current()).unwrap());
    drop(wallet.open_copy_records(&session, current()).unwrap());
    let personal = wallet.open_personal_records(&session, current()).unwrap();
    let note_id = random_id().unwrap();
    let category_id = random_id().unwrap();
    let first = write_record(
        &wallet,
        &session,
        &personal,
        note_id,
        None,
        Some(note(FIRST_NOTE)),
    );
    let updated = write_record(
        &wallet,
        &session,
        &personal,
        note_id,
        Some(first),
        Some(note(CAPTURED_NOTE)),
    );
    assert_ne!(first, updated);
    let category = write_record(
        &wallet,
        &session,
        &personal,
        category_id,
        None,
        Some(PersonalValue::Category {
            name: "Disposable deleted category".into(),
        }),
    );
    assert_ne!(
        category,
        write_record(
            &wallet,
            &session,
            &personal,
            category_id,
            Some(category),
            None
        )
    );
    let snapshot = wallet.personal_records(&session, &personal).unwrap();
    assert_eq!(snapshot.summary.generation, 4);
    assert_eq!(snapshot.summary.tombstones, 1);
    drop(personal);
    wallet.close().unwrap();
    write_private(
        &stage.join("source-opening.json"),
        &serde_json::to_vec(&selection).unwrap(),
    );
}

fn open_source(stage: &Path) -> (NativeWallet, Session, SourceOpening, Zeroizing<Vec<u8>>) {
    let opening: SourceOpening =
        serde_json::from_slice(&read_private(&stage.join("source-opening.json"), 1024)).unwrap();
    let password = read_factor(&stage.join("factors/source"));
    let credential = || opening.credential(&password);
    let (wallet, session) = NativeWallet::begin_open(&stage.join("source"), opening.vault)
        .unwrap()
        .open_methods(credential())
        .unwrap();
    (wallet, session, opening, password)
}

fn mutate(stage: &Path) {
    let (mut wallet, session, opening, password) = open_source(stage);
    let personal = wallet
        .open_personal_records(&session, opening.credential(&password))
        .unwrap();
    let previous = wallet.personal_records(&session, &personal).unwrap();
    let record = previous.records.iter().find(|row| {
        matches!(&row.value, Some(PersonalValueView::Note { text, .. }) if text == CAPTURED_NOTE)
    }).expect("original captured note required");
    write_record(
        &wallet,
        &session,
        &personal,
        record.id,
        Some(record.revision),
        Some(note(LATER_NOTE)),
    );
    drop(personal);
    wallet.close().unwrap();
}

fn commitment<T: Serialize>(value: &T) -> String {
    let encoded = Zeroizing::new(serde_json::to_vec(value).unwrap());
    hex::encode(Sha256::digest(&*encoded))
}

fn personal_summary(view: &PersonalRecordsView) -> serde_json::Value {
    json!({ "summary": view.summary, "selected_revision_values_sha256": commitment(view) })
}

fn selected_files(root: &Path) -> BTreeMap<PathBuf, serde_json::Value> {
    fn visit(root: &Path, dir: &Path, output: &mut BTreeMap<PathBuf, serde_json::Value>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.is_dir() {
                visit(root, &path, output);
                continue;
            }
            assert!(meta.is_file());
            let mut hash = Sha256::new();
            std::io::copy(&mut BufReader::new(File::open(&path).unwrap()), &mut hash).unwrap();
            output.insert(
                path.strip_prefix(root).unwrap().into(),
                json!({
                    "bytes": meta.len(), "mode": meta.mode() & 0o777,
                    "sha256": hex::encode(hash.finalize()),
                }),
            );
        }
    }
    let mut output = BTreeMap::new();
    visit(root, root, &mut output);
    output
}

fn source_audit(stage: &Path, output: &Path) {
    let (mut wallet, session, opening, password) = open_source(stage);
    let credential = || opening.credential(&password);
    let copies = wallet.open_copy_records(&session, credential()).unwrap();
    let copied = wallet.copy_list(&session, &copies).unwrap();
    let personal = wallet
        .open_personal_records(&session, credential())
        .unwrap();
    let observation = wallet
        .observe_recovery(&session, credential(), None)
        .unwrap();
    let inventory = wallet.recovery_inventory(&session, &observation).unwrap();
    assert_eq!(inventory.rows.len(), 2);
    assert!(
        inventory
            .rows
            .iter()
            .any(|row| row.origin == RecoveryOrigin::Derived && row.label == SOURCE_LABEL)
    );
    assert!(
        inventory
            .rows
            .iter()
            .any(|row| row.origin == RecoveryOrigin::ImportedViewing)
    );
    assert!(inventory.later_inventory_unknown && !inventory.whole_wallet_complete);
    let personal = personal_summary(&wallet.personal_records(&session, &personal).unwrap());
    wallet.close().unwrap();
    let report = json!({
        "local_catalog_generation": inventory.catalog_generation,
        "rows_sha256": commitment(&inventory.rows),
        "obligations_sha256": commitment(&inventory.obligations),
        "known_pending_count": inventory.obligations.known_pending_count,
        "financial_inventory_complete": inventory.obligations.financial_inventory_complete,
        "copies": copied,
        "personal": personal,
        "source_files": selected_files(&stage.join("source")),
    });
    write_private(output, &serde_json::to_vec_pretty(&report).unwrap());
}

fn destination_audit(
    destination: &Path,
    factor: &Path,
    output: &Path,
    scratch: &Path,
    args: &[String],
) {
    let password = read_factor(factor);
    let [crypto, crypto_sha, scopes, scopes_sha, archive, archive_sha] = args else {
        panic!("destination audit requires crypto, scopes, archive and their SHA-256 pins");
    };
    let (checker, helpers) = validators(
        scratch,
        [crypto, crypto_sha, scopes, scopes_sha, archive, archive_sha],
    );
    let original_files = selected_files(destination);
    let (opening, slot) =
        RestoreOpening::begin_existing(destination).expect("selected destination required");
    let staged = opening
        .open_password(slot, &password, &checker, &helpers)
        .unwrap();
    let progress = staged.progress().unwrap();
    let catalog = staged.captured_catalog().unwrap();
    assert_eq!(catalog.accounts.len(), 1);
    assert_eq!(catalog.accounts[0].label, SOURCE_LABEL);
    assert_eq!(catalog.accounts[0].account_index, 0);
    assert_eq!(catalog.imported_viewing, 1);
    assert_eq!(catalog.imported_spending, 0);
    assert!(progress.activation_pending && !progress.current_catalog_established);
    assert!(!progress.later_inventory_known && !progress.pending_obligations_established);
    assert_eq!(progress.rows.len(), 2);
    assert!(
        progress
            .rows
            .iter()
            .all(|row| !row.financially_usable && !row.shared_current_dependencies_established)
    );
    assert!(progress.rows.iter().any(
        |row| row.origin == RestoreOrigin::Derived && row.material == RestoreMaterial::Missing
    ));
    assert!(
        progress
            .rows
            .iter()
            .any(|row| row.origin == RestoreOrigin::ImportedViewing
                && row.material == RestoreMaterial::Included)
    );
    let personal = staged.personal_records().unwrap();
    assert!(personal.records.iter().any(|row| matches!(&row.value, Some(PersonalValueView::Note { text, .. }) if text == CAPTURED_NOTE)));
    assert!(
        personal
            .records
            .iter()
            .any(|row| !row.conflicted && row.value.is_none())
    );
    assert_eq!(personal.summary.generation, 4);
    assert_eq!(personal.summary.tombstones, 1);
    let report = json!({
        "progress": progress,
        "source_identity": staged.source_identity().unwrap(),
        "catalog_sha256": commitment(&catalog),
        "personal": personal_summary(&personal),
        "policy_generation": staged.policy_generation().unwrap(),
        "destination_files": original_files,
    });
    drop(staged);
    assert_eq!(selected_files(destination), original_files);
    write_private(output, &serde_json::to_vec_pretty(&report).unwrap());
}

fn main() {
    // Preserve coarse diagnostic locations without printing arbitrary native
    // failure details, fixture paths, private records or factor material.
    std::panic::set_hook(Box::new(|failure| {
        if let Some(location) = failure.location() {
            eprintln!("S10 fixture refused at line {}", location.line());
        }
    }));
    let args: Vec<_> = std::env::args().skip(1).collect();
    match args.as_slice() {
        [phase, stage, roles @ ..] if phase == "setup" => setup(Path::new(stage), roles),
        [phase, stage] if phase == "mutate" => mutate(Path::new(stage)),
        [phase, stage, output] if phase == "source-audit" => {
            source_audit(Path::new(stage), Path::new(output))
        }
        [phase, destination, factor, output, scratch, roles @ ..]
            if phase == "destination-audit" =>
        {
            destination_audit(
                Path::new(destination),
                Path::new(factor),
                Path::new(output),
                Path::new(scratch),
                roles,
            )
        }
        _ => panic!("expected setup, mutate, source-audit or destination-audit"),
    }
}
