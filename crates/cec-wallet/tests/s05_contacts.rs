//! Metadata-only protected contacts through ordinary native APIs. No helpers,
//! signatures, headers, proofs, provider actors or financial dispatch run here.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]

use cec_wallet::{
    native_session::{LifecycleEvent, NativeWallet, PersonalRecords, PersonalValueView, Session},
    personal_records::{
        Appearance, ContactDestination, ContactProvenance, PersonalMutation, PersonalResolution,
        PersonalValue,
    },
    personal_sync::{PersonalSync, SyncView},
    protected_setup::{Credential, MethodChange, ProtectedSetup, Protection},
};
use cec_wallet_catalog::ImportedIdentity;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::{Path, PathBuf},
};
type Id = [u8; 32];
const CONTACT: Id = [10; 32];
const DELETED: Id = [11; 32];
const PREFERENCE: Id = [12; 32];
const MARKER: &str = "S05_PRIVATE_CONTACT_CANARY";
const PASSWORD: &[u8] = b"S05 fresh metadata-only custody";

fn current() -> Credential<'static> {
    Credential::Password {
        slot: [2; 16],
        password: PASSWORD,
    }
}
fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
fn private_write(path: &Path, bytes: &[u8]) {
    fs::write(path, bytes).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
}
fn base() -> PathBuf {
    let path =
        PathBuf::from(std::env::var_os("CEC_S05_ROOT").expect("explicit private S05 scratch root"));
    assert!(path.is_absolute());
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&path)
        .unwrap();
    assert_eq!(fs::metadata(&path).unwrap().permissions().mode() & 0o077, 0);
    fs::canonicalize(path).unwrap()
}
fn files(root: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
    fn visit(root: &Path, path: &Path, result: &mut BTreeMap<PathBuf, Vec<u8>>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            assert_eq!(entry.metadata().unwrap().permissions().mode() & 0o077, 0);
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
// Test-only same-original enrollment fixture: copy only fresh CLOSED custody.
// No unlocked capability crosses endpoints, and each opts in independently.
fn copy_closed(source: &Path, destination: &Path) {
    mkdir(destination);
    for (path, bytes) in files(source) {
        let target = destination.join(path);
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(target.parent().unwrap())
            .unwrap();
        private_write(&target, &bytes);
    }
}
fn create(path: &Path, vault: Id) {
    let mut custody = ProtectedSetup::create(
        path,
        vault,
        Protection::Password {
            slot: [2; 16],
            password: PASSWORD,
        },
        [3; 32],
        [4; 32],
        "fresh metadata catalog",
    )
    .unwrap();
    custody.allocate_initial_catalog(current()).unwrap();
}
fn destination(seed: u8) -> ContactDestination {
    let mut recipient = [0; 32];
    recipient[0] = seed;
    ContactDestination {
        recipient,
        identity: ImportedIdentity {
            owner: [seed; 32],
            network: [seed + 10; 32],
            configuration: [seed + 20; 32],
            profile: [seed + 30; 32],
            genesis: [seed + 40; 32],
        },
    }
}
fn contact(name: &str) -> PersonalValue {
    let primary = destination(7);
    PersonalValue::Contact {
        name: name.into(),
        recipient: primary.recipient,
        identity: primary.identity,
        provenance: ContactProvenance::ImportedAdvisory,
        additional_destinations: vec![destination(8), destination(9)],
        favorite: true,
        private_note: MARKER.into(),
    }
}
fn control_name_contact() -> PersonalValue {
    let mut value = contact("unsafe\ncontrol");
    if let PersonalValue::Contact {
        additional_destinations,
        favorite,
        private_note,
        ..
    } = &mut value
    {
        additional_destinations.clear();
        *favorite = false;
        private_note.clear();
    }
    value
}
fn edit(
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
fn open(path: &Path, vault: Id) -> (NativeWallet, Session, PersonalRecords) {
    let (mut wallet, session) = NativeWallet::begin_open(path, vault)
        .unwrap()
        .open_methods(current())
        .unwrap();
    // Initialization can advance CURRENT. Obtain the capability after that cut.
    drop(wallet.open_personal_records(&session, current()).unwrap());
    let records = wallet.open_personal_records(&session, current()).unwrap();
    (wallet, session, records)
}
fn enroll(wallet: &NativeWallet, session: &Session, records: &PersonalRecords) -> PersonalSync {
    let preview = wallet.preview_personal_sync(session, records).unwrap();
    let authorization = wallet
        .approve(session, preview.authorization_preview())
        .unwrap();
    wallet
        .enable_personal_sync(session, records, &preview, &authorization)
        .unwrap()
}
fn revision(view: &SyncView, id: Id) -> Id {
    view.records
        .records
        .iter()
        .find(|r| r.id == id)
        .unwrap()
        .revision
}
fn assert_contact(value: &Option<PersonalValueView>) {
    match value {
        Some(PersonalValueView::Contact {
            recipient,
            context,
            additional_destinations,
            favorite,
            private_note,
            provenance,
            ..
        }) => {
            let expected = destination(7);
            assert!(*recipient == expected.recipient);
            assert!(context.owner == expected.identity.owner);
            assert!(context.network == expected.identity.network);
            assert!(context.configuration == expected.identity.configuration);
            assert!(context.profile == expected.identity.profile);
            assert!(context.genesis == expected.identity.genesis);
            assert_eq!(*provenance, ContactProvenance::ImportedAdvisory);
            assert!(*favorite);
            assert!(private_note == MARKER);
            assert_eq!(additional_destinations.len(), 2);
            for (actual, seed) in additional_destinations.iter().zip([8, 9]) {
                let expected = destination(seed);
                assert!(actual.recipient == expected.recipient);
                assert!(actual.context.owner == expected.identity.owner);
                assert!(actual.context.network == expected.identity.network);
                assert_eq!(
                    actual.context.configuration,
                    expected.identity.configuration
                );
                assert!(actual.context.profile == expected.identity.profile);
                assert!(actual.context.genesis == expected.identity.genesis);
            }
        }
        _ => panic!("S05_CONTACT_MISSING"),
    }
}
fn fingerprint(view: &SyncView) -> Id {
    let conflicts: Vec<_> = view
        .conflicts
        .iter()
        .map(|c| (c.record_id, &c.heads))
        .collect();
    Sha256::digest(serde_json::to_vec(&(&view.summary, &view.records, conflicts)).unwrap()).into()
}
#[test]
fn protected_contacts_manual_sync_and_cold_authentication() {
    let root = base().join(format!(
        "native-{}-{}",
        std::process::id(),
        hex::encode(cec_wallet::personal_records::random_id().unwrap())
    ));
    mkdir(&root);
    let source = root.join("source");
    let target = root.join("target");
    let foreign = root.join("foreign");
    let exchange_directory = root.join("exchange");
    mkdir(&exchange_directory);
    create(&source, [1; 32]);
    create(&foreign, [2; 32]);
    let (wallet, session, records) = open(&source, [1; 32]);
    for mutation in [
        edit(10, CONTACT, None, Some(contact("common"))),
        edit(11, DELETED, None, Some(contact("deletable"))),
        edit(
            12,
            PREFERENCE,
            None,
            Some(PersonalValue::Preference {
                appearance: Appearance::Dark,
            }),
        ),
    ] {
        wallet
            .mutate_personal_records(&session, &records, &mutation)
            .unwrap();
    }
    assert_eq!(
        wallet
            .personal_records(&session, &records)
            .unwrap()
            .summary
            .generation,
        3
    );
    drop(records);
    wallet.close().unwrap();
    // Exact closed fresh installation copy. Relocating its protected payload is
    // correctly refused; endpoint B must retain the original logical path.
    copy_closed(&source, &target);
    let before = files(&target);
    assert!(match NativeWallet::begin_open(&target, [1; 32]) {
        Ok(opening) => opening.open_methods(current()).is_err(),
        Err(_) => true,
    });
    assert!(files(&target) == before);
    let (wallet, session, records) = open(&source, [1; 32]);
    let (stranger, stranger_session, stranger_records) = open(&foreign, [2; 32]);
    let mut a = enroll(&wallet, &session, &records);
    let foreign_sync = enroll(&stranger, &stranger_session, &stranger_records);
    let initial = a.acquire().unwrap();
    assert_contact(
        &initial
            .records
            .records
            .iter()
            .find(|r| r.id == CONTACT)
            .unwrap()
            .value,
    );
    let change = edit(
        20,
        CONTACT,
        Some(revision(&initial, CONTACT)),
        Some(contact("branch A")),
    );
    let edited = a.mutate(&change).unwrap();
    assert_eq!(edited.summary.generation, 4);
    assert_eq!(a.mutate(&change).unwrap().summary, edited.summary);
    let before = files(&source);
    assert!(
        a.mutate(&edit(
            26,
            CONTACT,
            Some(revision(&edited, CONTACT)),
            Some(control_name_contact())
        ))
        .is_err()
    );
    assert!(files(&source) == before);
    let mut changed_retry = change.clone();
    changed_retry.value = Some(contact("changed retry"));
    assert!(a.mutate(&changed_retry).is_err());
    assert!(
        a.mutate(&edit(
            21,
            CONTACT,
            Some(revision(&initial, CONTACT)),
            Some(contact("stale writer"))
        ))
        .is_err()
    );
    assert!(files(&source) == before);
    a.mutate(&edit(22, DELETED, Some(revision(&initial, DELETED)), None))
        .unwrap();
    let branch_a = exchange_directory.join("branch-a.sync");
    let branch_b = exchange_directory.join("branch-b.sync");
    a.export_file([30; 32], &branch_a).unwrap();
    endpoint(&root, &source, &target, &exchange_directory, "branch");
    let target_before = files(&target);
    endpoint(
        &root,
        &source,
        &target,
        &exchange_directory,
        "cold-unresolved",
    );
    assert!(files(&target) == target_before);
    for file in [&branch_b, &exchange_directory.join("converged.sync")] {
        let preview = a.preview_file(file).unwrap();
        a.apply(&preview).unwrap();
    }
    let unresolved = a.acquire().unwrap();
    // Eight exact retained revisions and three export/import receipts.
    assert_eq!(unresolved.summary.generation, 11);
    assert_eq!(unresolved.summary.conflicts, 2);
    let conflict = unresolved
        .conflicts
        .iter()
        .find(|c| c.record_id == CONTACT)
        .unwrap();
    assert_eq!(conflict.heads.len(), 2);
    for head in &conflict.heads {
        assert_contact(&head.value);
    }
    let found = wallet
        .search_contacts(&session, &records, MARKER, true, 32)
        .unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].id, CONTACT);
    assert!(found[0].conflicted && found[0].value.is_none() && found[0].revision == [0; 32]);
    assert!(
        wallet
            .search_contacts(&session, &records, "deletable", false, 32)
            .unwrap()
            .is_empty()
    );
    let replay_before = a.acquire().unwrap().summary;
    let replay = a.preview_file(&branch_b).unwrap();
    a.apply(&replay).unwrap();
    assert_eq!(a.acquire().unwrap().summary, replay_before);
    let retry = exchange_directory.join("retry.sync");
    a.retry_export([30; 32], &retry).unwrap();
    assert!(fs::read(&retry).unwrap() == fs::read(&branch_a).unwrap());
    let foreign_before = files(&foreign);
    assert!(foreign_sync.preview_file(&branch_a).is_err());
    assert!(files(&foreign) == foreign_before);
    assert!(
        wallet
            .preview_personal_sync(&session, &stranger_records)
            .is_err()
    );
    let raw = fs::read(&branch_a).unwrap();
    assert!(!raw.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));
    for (name, bytes) in [
        ("altered.sync", {
            let mut bytes = raw.clone();
            let middle = bytes.len() / 2;
            bytes[middle] ^= 1;
            bytes
        }),
        ("truncated.sync", raw[..raw.len() - 1].to_vec()),
        ("trailing.sync", [raw.as_slice(), &[0]].concat()),
    ] {
        let path = exchange_directory.join(name);
        private_write(&path, &bytes);
        let before = files(&source);
        assert!(a.preview_file(&path).is_err());
        assert!(files(&source) == before);
    }
    endpoint(&root, &source, &target, &exchange_directory, "resolve");
    let preview = a
        .preview_file(&exchange_directory.join("resolved.sync"))
        .unwrap();
    a.apply(&preview).unwrap();
    let stale = a.preview_file(&branch_b).unwrap();
    a.apply(&stale).unwrap();
    assert_resolved(&a.acquire().unwrap());
    let preference_parent = revision(&a.acquire().unwrap(), PREFERENCE);
    a.mutate(&edit(
        43,
        PREFERENCE,
        Some(preference_parent),
        Some(PersonalValue::Preference {
            appearance: Appearance::Light,
        }),
    ))
    .unwrap();
    a.export_file(
        [44; 32],
        &exchange_directory.join("appearance-excluded.sync"),
    )
    .unwrap();
    endpoint(&root, &source, &target, &exchange_directory, "final");
    let target_before = files(&target);
    endpoint(
        &root,
        &source,
        &target,
        &exchange_directory,
        "cold-resolved",
    );
    assert!(files(&target) == target_before);
    let final_cut = a.acquire().unwrap();
    // Eleven source revisions (one local Appearance edit), five receipts.
    assert_eq!(final_cut.summary.generation, 16);
    assert!(!format!("{final_cut:?} {records:?}").contains(MARKER));
    for bytes in files(&target).values() {
        assert!(!bytes.windows(MARKER.len()).any(|w| w == MARKER.as_bytes()));
    }
    drop(a);
    drop(records);
    wallet.close().unwrap();
    drop(foreign_sync);
    drop(stranger_records);
    stranger.close().unwrap();
    let tampered = root.join("tampered");
    copy_closed(&source, &tampered);
    let selected = files(&tampered)
        .into_keys()
        .find(|p| p.file_name().unwrap() == "personal-records-v1")
        .unwrap();
    let path = tampered.join(selected);
    let mut bytes = fs::read(&path).unwrap();
    let middle = bytes.len() / 2;
    bytes[middle] ^= 1;
    private_write(&path, &bytes);
    let before = files(&tampered);
    // Mount the corrupt copy at its VALID original logical path: this refusal
    // establishes ciphertext authentication, independent of relocation refusal.
    endpoint(&root, &source, &tampered, &exchange_directory, "tampered");
    assert!(files(&tampered) == before);
}

#[test]
fn protected_contacts_search_current_and_session_switch() {
    let root = base().join(format!(
        "current-{}-{}",
        std::process::id(),
        hex::encode(cec_wallet::personal_records::random_id().unwrap())
    ));
    mkdir(&root);
    let source = root.join("custody");
    create(&source, [1; 32]);
    // An independently authenticated configuration writer advances CURRENT;
    // the old display capability must conceal rather than reuse its old view.
    let (reader, reader_session, reader_records) = open(&source, [1; 32]);
    reader
        .mutate_personal_records(
            &reader_session,
            &reader_records,
            &edit(10, CONTACT, None, Some(contact("resolved"))),
        )
        .unwrap();
    assert_eq!(
        reader
            .search_contacts(&reader_session, &reader_records, "resolved", false, 32)
            .unwrap()
            .len(),
        1
    );
    let (mut changer, changer_session) = NativeWallet::begin_open(&source, [1; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let change = changer
        .preview_method(
            &changer_session,
            [90; 32],
            MethodChange::AddPassword {
                slot: [3; 16],
                password: b"S05 independent method",
            },
        )
        .unwrap();
    changer
        .change_method(&changer_session, &change, current())
        .unwrap();
    assert!(
        reader
            .search_contacts(&reader_session, &reader_records, "", false, 32)
            .is_err()
    );
    drop(reader_records);
    reader.close().unwrap();
    changer.close().unwrap();
    let (reader, reader_session, reader_records) = open(&source, [1; 32]);
    assert_eq!(
        reader
            .search_contacts(&reader_session, &reader_records, "resolved", false, 32)
            .unwrap()
            .len(),
        1
    );
    reader
        .lifecycle_handle()
        .notify(LifecycleEvent::SessionSwitch)
        .unwrap();
    assert!(
        reader
            .search_contacts(&reader_session, &reader_records, "", false, 32)
            .is_err()
    );
    drop(reader_records);
    reader.close().unwrap();
}

fn assert_resolved(view: &SyncView) {
    assert!(view.conflicts.is_empty());
    assert!(
        view.records
            .records
            .iter()
            .find(|r| r.id == DELETED)
            .unwrap()
            .value
            .is_none()
    );
    assert_contact(
        &view
            .records
            .records
            .iter()
            .find(|r| r.id == CONTACT)
            .unwrap()
            .value,
    );
}

// Endpoint B has its own filesystem/process namespace, with the exact original
// logical custody path. This preserves all existing location-bound authentication
// without rewriting a payload, sharing an unlocked handle or weakening a guard.
fn endpoint(root: &Path, logical: &Path, physical: &Path, exchange_directory: &Path, phase: &str) {
    use std::{
        collections::BTreeSet,
        os::unix::process::CommandExt,
        process::{Command, Stdio},
        time::{Duration, Instant},
    };
    let executable = std::env::current_exe().unwrap();
    let output = Command::new("/usr/bin/ldd")
        .env_clear()
        .arg(&executable)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(!text.contains("not found"));
    let libraries: BTreeSet<_> = text
        .split_whitespace()
        .filter(|p| p.starts_with('/'))
        .map(str::to_owned)
        .collect();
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
    command
        .arg("--ro-bind")
        .arg(executable)
        .arg("/runtime/test")
        .arg("--bind")
        .arg(physical)
        .arg(logical)
        .arg("--bind")
        .arg(exchange_directory)
        .arg("/exchange")
        .args(["--setenv", "CEC_S05_COLD_CUSTODY"])
        .arg(logical)
        .args(["--setenv", "CEC_S05_ENDPOINT_PHASE"])
        .arg(phase)
        .args([
            "--chdir",
            "/scratch",
            "--",
            "/runtime/test",
            "protected_contacts_fresh_cold_child",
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
    let mut child = command.spawn().unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    loop {
        if child.try_wait().unwrap().is_some() {
            break;
        }
        if Instant::now() >= deadline {
            let _ = child.kill();
            let _ = child.wait();
            panic!("S05_ENDPOINT_TIMEOUT");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    private_write(
        &root.join(format!("endpoint-{phase}.stdout")),
        &output.stdout,
    );
    private_write(
        &root.join(format!("endpoint-{phase}.stderr")),
        &output.stderr,
    );
    private_write(
        &root.join(format!("endpoint-{phase}.status")),
        format!(
            "success={}\nexit_code={:?}\n",
            output.status.success(),
            output.status.code()
        )
        .as_bytes(),
    );
    assert!(output.status.success(), "S05_ENDPOINT_CHILD_FAILED");
    assert!(
        output
            .stdout
            .windows(b"1 passed; 0 failed".len())
            .any(|w| w == b"1 passed; 0 failed")
    );
}

#[test]
#[ignore = "only parent-created isolated same-original S05 endpoint namespace"]
fn protected_contacts_fresh_cold_child() {
    let custody = fs::canonicalize(PathBuf::from(
        std::env::var_os("CEC_S05_COLD_CUSTODY").unwrap(),
    ))
    .unwrap();
    let phase = std::env::var("CEC_S05_ENDPOINT_PHASE").unwrap();
    assert!(custody.is_absolute());
    assert!(!custody.parent().unwrap().join("foreign").exists());
    assert!(!custody.parent().unwrap().join("target").exists());
    assert!(!Path::new("/home").exists());
    let before = files(&custody);
    if phase == "tampered" {
        let (mut wallet, session) = NativeWallet::begin_open(&custody, [1; 32])
            .unwrap()
            .open_methods(current())
            .unwrap();
        assert!(wallet.open_personal_records(&session, current()).is_err());
        wallet.close().unwrap();
        assert!(files(&custody) == before);
        return;
    }
    assert!(
        NativeWallet::begin_open(&custody, [1; 32])
            .unwrap()
            .open_methods(Credential::Password {
                slot: [2; 16],
                password: b"wrong independent credential"
            })
            .is_err()
    );
    assert!(files(&custody) == before);
    let (wallet, session, records) = open(&custody, [1; 32]);
    let mut b = enroll(&wallet, &session, &records);
    let exchange_directory = Path::new("/exchange");
    match phase.as_str() {
        "branch" => {
            let initial = b.acquire().unwrap();
            b.mutate(&edit(
                23,
                CONTACT,
                Some(revision(&initial, CONTACT)),
                Some(contact("branch B")),
            ))
            .unwrap();
            b.mutate(&edit(
                24,
                DELETED,
                Some(revision(&initial, DELETED)),
                Some(contact("stale deletable edit")),
            ))
            .unwrap();
            b.export_file([31; 32], &exchange_directory.join("branch-b.sync"))
                .unwrap();
            let branch_a = exchange_directory.join("branch-a.sync");
            let stale = b.preview_file(&branch_a).unwrap();
            b.mutate(&edit(
                25,
                [25; 32],
                None,
                Some(PersonalValue::Note {
                    account: None,
                    text: "independent private value".into(),
                    categories: vec![],
                }),
            ))
            .unwrap();
            let changed = files(&custody);
            assert!(b.apply(&stale).is_err());
            assert!(files(&custody) == changed);
            let preview = b.preview_file(&branch_a).unwrap();
            b.apply(&preview).unwrap();
            b.export_file([32; 32], &exchange_directory.join("converged.sync"))
                .unwrap();
            let cut = b.acquire().unwrap();
            assert_eq!(cut.summary.generation, 11);
            private_write(
                &exchange_directory.join("unresolved.sha"),
                &fingerprint(&cut),
            );
        }
        "resolve" => {
            let view = b.acquire().unwrap();
            for (request, id, value) in [
                (40, CONTACT, Some(contact("resolved"))),
                (41, DELETED, None),
            ] {
                let heads: Vec<_> = view
                    .conflicts
                    .iter()
                    .find(|c| c.record_id == id)
                    .unwrap()
                    .heads
                    .iter()
                    .map(|h| h.revision)
                    .collect();
                if id == CONTACT {
                    let unchanged = files(&custody);
                    assert!(
                        b.resolve(&PersonalResolution {
                            request_id: [46; 32],
                            record_id: id,
                            expected_heads: heads.clone(),
                            value: Some(control_name_contact())
                        })
                        .is_err()
                    );
                    assert!(files(&custody) == unchanged);
                }
                b.resolve(&PersonalResolution {
                    request_id: [request; 32],
                    record_id: id,
                    expected_heads: heads,
                    value,
                })
                .unwrap();
            }
            b.export_file([42; 32], &exchange_directory.join("resolved.sync"))
                .unwrap();
            assert_resolved(&b.acquire().unwrap());
        }
        "final" => {
            for name in ["branch-b.sync", "appearance-excluded.sync"] {
                let preview = b.preview_file(&exchange_directory.join(name)).unwrap();
                b.apply(&preview).unwrap();
            }
            let cut = b.acquire().unwrap();
            assert_resolved(&cut);
            assert_eq!(cut.summary.generation, 15);
            assert!(cut.records.records.iter().any(|r| r.id == PREFERENCE
                && matches!(
                    r.value,
                    Some(PersonalValueView::Preference {
                        appearance: Appearance::Dark
                    })
                )));
            private_write(&exchange_directory.join("resolved.sha"), &fingerprint(&cut));
            let pending = b
                .preview_file(&exchange_directory.join("resolved.sync"))
                .unwrap();
            wallet
                .lifecycle_handle()
                .notify(LifecycleEvent::ManualLock)
                .unwrap();
            let unchanged = files(&custody);
            assert!(b.apply(&pending).is_err());
            assert!(b.acquire().is_err());
            assert!(b.cached().is_err());
            assert!(
                wallet
                    .search_contacts(&session, &records, "", false, 32)
                    .is_err()
            );
            assert!(
                b.export_file([45; 32], &exchange_directory.join("locked.sync"))
                    .is_err()
            );
            assert!(!exchange_directory.join("locked.sync").exists());
            assert!(files(&custody) == unchanged);
        }
        "cold-unresolved" | "cold-resolved" => {
            let cut = b.acquire().unwrap();
            let name = if phase == "cold-unresolved" {
                "unresolved.sha"
            } else {
                "resolved.sha"
            };
            assert!(
                fingerprint(&cut).as_slice() == fs::read(exchange_directory.join(name)).unwrap()
            );
            if phase == "cold-resolved" {
                assert_resolved(&cut);
            } else {
                assert_eq!(cut.summary.conflicts, 2);
                for head in &cut
                    .conflicts
                    .iter()
                    .find(|c| c.record_id == CONTACT)
                    .unwrap()
                    .heads
                {
                    assert_contact(&head.value);
                }
            }
            wallet
                .lifecycle_handle()
                .notify(LifecycleEvent::ManualLock)
                .unwrap();
            assert!(b.acquire().is_err());
            assert!(b.cached().is_err());
            assert!(
                wallet
                    .search_contacts(&session, &records, "", false, 32)
                    .is_err()
            );
            assert!(files(&custody) == before);
        }
        _ => panic!("S05_UNKNOWN_ENDPOINT_PHASE"),
    }
    drop(b);
    drop(records);
    wallet.close().unwrap();
}
