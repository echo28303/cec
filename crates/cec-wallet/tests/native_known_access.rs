//! Ordinary-library current-v3 paired exchange and Known Access, with pinned
//! offline helpers and a source-denied fresh receiver process. No chain,
//! provider, factor ceremony or financial actor is selected.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_wallet::{
    native_session::{ExchangeCheckers, KnownAccessObservation, LifecycleEvent, NativeWallet},
    pndr_recovery_kit::ArchiveWorkerPin,
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_recovery_package::{OfflineChecker, portable},
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;

struct Scratch(PathBuf, bool);
impl Drop for Scratch {
    fn drop(&mut self) {
        if !self.1 && !std::thread::panicking() {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
fn password(value: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: [2; 16],
        password: value,
    }
}
fn current() -> Credential<'static> {
    password(b"S03 ordinary encrypted custody")
}
fn create_with(path: &Path, id: [u8; 32], password: &[u8]) -> ProtectedSetup {
    let mut custody = ProtectedSetup::create(
        path,
        id,
        Protection::Password {
            slot: [2; 16],
            password,
        },
        cec_wallet::wallet_recovery_package::portable::random_package_id().unwrap(),
        cec_wallet::wallet_recovery_package::portable::random_package_id().unwrap(),
        "ordinary account",
    )
    .unwrap();
    custody
        .allocate_initial_catalog(Credential::Password {
            slot: [2; 16],
            password,
        })
        .unwrap();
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
const CRYPTO_SHA: &str = "c492572631d69ce42e6043b355701d0aa6ffdf87b94d258619dd343729a5c656";
const SCOPES_SHA: &str = "f0624c4d727b1e99c746a1fbf4247876408b423b607bdcc17a242dd3ad8d7c06";
const ARCHIVE_SHA: &str = "fd9bda5f1151ca8b496786d29957683151ee47dd85ddeb30fa4e7f56b6a40a29";
const MARKER: &str = "S05A_EXPLICIT_PERSONAL_PRIVATE_MARKER";
#[path = "support/saved_copy_fixture.rs"]
mod saved_copy_fixture;

fn private_write(path: &Path, bytes: &[u8]) {
    OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap()
        .write_all(bytes)
        .unwrap();
}

fn private_json(path: &Path, value: &Value) {
    private_write(path, &serde_json::to_vec_pretty(value).unwrap());
}

fn fixture_password() -> Zeroizing<String> {
    let raw = Zeroizing::new(portable::random_package_id().unwrap());
    Zeroizing::new(hex::encode(raw.as_slice()))
}

fn observation_evidence(wallet: &NativeWallet, observation: &KnownAccessObservation) -> Value {
    wallet
        .authorize_known_access_publication(observation)
        .unwrap();
    let view = wallet.known_access_view(observation).unwrap();
    let details: Vec<_> = view
        .rows
        .iter()
        .map(|row| {
            let detail = wallet
                .known_access_detail(observation, row.reference)
                .unwrap();
            json!({
                "reference": hex::encode(row.reference),
                "request_id": hex::encode(detail.original_request_id),
                "capture": detail.capture.map(hex::encode),
                "generation": detail.source_generation,
            })
        })
        .collect();
    json!({"view": view, "details": details})
}

fn file_digests(files: &BTreeMap<PathBuf, Vec<u8>>) -> BTreeMap<&Path, String> {
    files
        .iter()
        .map(|(path, bytes)| (path.as_path(), hex::encode(Sha256::digest(bytes))))
        .collect()
}

fn pin_digest(hex_digest: &str) -> [u8; 32] {
    hex::decode(hex_digest).unwrap().try_into().unwrap()
}

#[test]
#[ignore = "explicit pinned offline crypto/scopes/corrected ND1; genuine source-denied destination path"]
fn genuine_v3_exchange_known_access_and_cold_reopen() {
    use cec_disclosure::{
        account_view::{self as view, ImportExpectations, PinnedHelpers},
        bounded_worker::PinnedSealWorker,
    };
    use cec_wallet::{
        personal_records::{PersonalMutation, PersonalValue},
        protected_setup::ImportedAccountApproval,
        selected_spending,
    };
    use saved_copy_fixture::{content, helper};

    let root = match std::env::var_os("CEC_S16_FIXTURE_ROOT") {
        Some(path) => {
            let path = PathBuf::from(path);
            assert!(path.is_absolute() && path.parent().unwrap().is_dir());
            assert_eq!(
                path.parent().unwrap().canonicalize().unwrap(),
                path.parent().unwrap()
            );
            Scratch(path, true)
        }
        None => Scratch(
            PathBuf::from("/dev/shm").join(format!(
                "cec-s05a-library-{}-{}",
                std::process::id(),
                hex::encode(portable::random_package_id().unwrap())
            )),
            false,
        ),
    };
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let (crypto, crypto_hash) = helper(&root.0, "CEC_S01_VIEW_CRYPTO", "crypto", CRYPTO_SHA);
    let (scopes, scope_hash) = helper(&root.0, "CEC_S01_VIEW_SCOPES", "scopes", SCOPES_SHA);
    let (fixture, fixture_hash) = saved_copy_fixture::nd1_helper(&root.0);
    let helpers = PinnedHelpers::pin(&crypto, crypto_hash, &scopes, scope_hash).unwrap();
    let worker = PinnedSealWorker::pin(&fixture, fixture_hash)
        .unwrap_or_else(|_| panic!("S03 ND1 helper pin refused"));
    let checker = OfflineChecker {
        worker: if root.1 {
            let (path, sha256) = helper(&root.0, "CEC_S16_ARCHIVE", "archive", ARCHIVE_SHA);
            ArchiveWorkerPin { path, sha256 }
        } else {
            ArchiveWorkerPin {
                path: root.0.join("unused-archive-worker"),
                sha256: [0; 32],
            }
        },
        workspace: root.0.clone(),
    };
    let directory = root.0.join("custody");
    // The receiver executable contains no source credential/root secret.
    let source_password = fixture_password();
    let mut custody = create_with(&directory, [1; 32], source_password.as_bytes());
    let source_current = || password(source_password.as_bytes());
    let recipient = custody.import_recipient(source_current()).unwrap();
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
                source_current(),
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
        .open_methods(source_current())
        .unwrap();
    drop(
        wallet
            .open_personal_records(&session, source_current())
            .unwrap(),
    );
    let personal = wallet
        .open_personal_records(&session, source_current())
        .unwrap();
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
    use cec_wallet::{
        native_session::{ExchangePayload, ExchangePreview, ExchangeSource},
        paired_exchange::ExchangeKind,
    };
    let source_before = files(&directory);
    let destination = root.0.join("receiver");
    let receiver_password = fixture_password();
    let receiver_password_file = root.0.join("receiver.password");
    if root.1 {
        private_write(&root.0.join("source.password"), source_password.as_bytes());
        private_write(&receiver_password_file, receiver_password.as_bytes());
    }
    let receiver_current = || {
        if root.1 {
            password(receiver_password.as_bytes())
        } else {
            current()
        }
    };
    let Credential::Password {
        password: receiver_secret,
        ..
    } = receiver_current()
    else {
        unreachable!()
    };
    drop(create_with(&destination, [70; 32], receiver_secret));
    let (receiver, receiver_session) = NativeWallet::begin_open(&destination, [70; 32])
        .unwrap()
        .open_methods(receiver_current())
        .unwrap();
    let receiver_before = files(&destination);
    let request = receiver
        .create_exchange_request(
            &receiver_session,
            ExchangeKind::FullWallet,
            receiver_current(),
        )
        .unwrap();
    let saved = root.0.join("paired.cec");
    let source = || ExchangeSource::FullWallet {
        own_original: None,
        checker: &checker,
        helpers: Some(&helpers),
    };
    let action = wallet
        .preview_exchange_export(
            &session,
            &request.to_qr(),
            &saved,
            source(),
            source_current(),
        )
        .unwrap();
    match wallet.exchange_export_scope(&action).unwrap() {
        ExchangePreview::FullWallet(p) => {
            assert!(p.personal.is_some());
            assert!(!p.known_uncovered.is_empty());
            assert_eq!(p.current.as_ref().unwrap().imports.len(), 1);
        }
        _ => panic!("wrong source role"),
    }
    assert!(
        wallet
            .approve(&session, action.authorization_preview())
            .is_err()
    );
    let confirmation = wallet
        .confirm_exchange_export(&action, source(), source_current())
        .unwrap();
    assert!(
        receiver
            .preview_exchange_import(&receiver_session, &request.to_qr(), &saved)
            .is_err()
    );
    let incoming = receiver
        .preview_exchange_import(&receiver_session, &confirmation.to_qr(), &saved)
        .unwrap();
    let result = receiver
        .confirm_exchange_import(
            &incoming,
            receiver_current(),
            ExchangeCheckers {
                checker: &checker,
                helpers: Some(&helpers),
            },
        )
        .unwrap();
    assert_eq!(result.receipt().request_id, request.request_id());
    assert_eq!(result.receipt().kind, ExchangeKind::FullWallet);
    assert!(matches!(
        receiver.exchange_result_payload(&result).unwrap(),
        ExchangePayload::FullWallet(_)
    ));
    // FullWallet accepts an inactive package. Receiver CURRENT, root and Catalog
    // are unchanged; only exchange originals may have been added.
    let receiver_after = files(&destination);
    for (name, bytes) in &receiver_before {
        assert_eq!(
            receiver_after.get(name),
            Some(bytes),
            "receiver owning state replaced"
        );
    }
    let source_after = files(&directory);
    for (name, bytes) in &source_before {
        assert_eq!(
            source_after.get(name),
            Some(bytes),
            "source owning state replaced"
        );
    }
    use cec_wallet::native_session::{KnownAccessRole, KnownAccessStage};
    let checks = || ExchangeCheckers {
        checker: &checker,
        helpers: Some(&helpers),
    };
    let source_observation = wallet
        .acquire_known_access(&session, source_current(), checks(), None)
        .unwrap();
    wallet
        .authorize_known_access_publication(&source_observation)
        .unwrap();
    let source_view = wallet.known_access_view(&source_observation).unwrap();
    assert_eq!(source_view.rows.len(), 1);
    assert_eq!(source_view.rows[0].role, KnownAccessRole::FullWallet);
    assert_eq!(
        source_view.rows[0].stage,
        KnownAccessStage::LocallyPublished
    );
    let observation = receiver
        .acquire_known_access(&receiver_session, receiver_current(), checks(), None)
        .unwrap();
    receiver
        .authorize_known_access_publication(&observation)
        .unwrap();
    let view = receiver.known_access_view(&observation).unwrap();
    assert_eq!(view.rows.len(), 1);
    let safe_debug = format!("{view:?}");
    assert!(!safe_debug.contains(MARKER));
    assert!(!safe_debug.contains("cec-s05a-library"));
    assert!(!safe_debug.contains(&confirmation.to_qr()));
    assert!(!safe_debug.contains(&request.to_qr()));
    assert_eq!(view.rows[0].role, KnownAccessRole::FullWallet);
    assert_eq!(
        view.rows[0].stage,
        KnownAccessStage::LocalInactiveAcceptance
    );
    assert!(view.local_records_complete);
    assert!(!view.refresh_failed && !view.limit_reached);
    assert!(!view.exhaustive_copy_inventory && !view.rollback_or_total_deletion_detectable);
    let row = &view.rows[0];
    assert!(row.original_root_capability && row.personal_snapshot_included);
    assert!(row.known_uncovered_accounts >= 1);
    assert_eq!(row.accounts.len(), 1);
    assert!(
        !row.delivery_established
            && !row.writer_authority_established
            && !row.installation_root_adopted
    );
    assert_eq!(
        receiver
            .known_access_detail(&observation, row.reference)
            .unwrap()
            .original_request_id,
        request.request_id()
    );
    assert!(!source_view.rows[0].delivery_established);
    let detail = receiver
        .known_access_detail(&observation, row.reference)
        .unwrap();
    let expected_ids = [
        row.reference,
        detail.original_request_id,
        detail.capture.unwrap(),
    ]
    .concat();
    private_write(&root.0.join("expected-row"), &expected_ids);
    let before_display = files(&destination);
    for _ in 0..3 {
        assert_eq!(
            receiver.known_access_view(&observation).unwrap().rows[0].stage,
            KnownAccessStage::LocalInactiveAcceptance
        );
    }
    assert_eq!(files(&destination), before_display);
    assert_eq!(files(&destination), receiver_after);
    assert_eq!(files(&directory), source_after);
    assert!(wallet.known_access_view(&observation).is_err());
    assert!(
        receiver
            .acquire_known_access(
                &receiver_session,
                password(b"incorrect fixture credential"),
                checks(),
                Some(&observation),
            )
            .is_err()
    );
    let request_id = hex::encode(request.request_id());
    let result_name = format!(".exchange-{request_id}-result");
    let publication_name = format!(".exchange-{request_id}-published");
    if root.1 {
        let receipt = result.receipt();
        let source = observation_evidence(&wallet, &source_observation);
        let receiver_evidence = observation_evidence(&receiver, &observation);
        receiver.close().unwrap();
        wallet.close().unwrap();
        cold(&root.0, &destination, Some(&receiver_password_file));
        private_json(
            &root.0.join("selection.json"),
            &json!({
                "request_id": request_id,
                "capture": detail.capture.map(hex::encode),
                "receipt_id": hex::encode(receipt.receipt_id),
                "result_id": hex::encode(receipt.result_id),
                "carrier_digest": hex::encode(receipt.carrier_digest),
                "result_name": result_name,
                "publication_name": publication_name,
                "source": source,
                "receiver": receiver_evidence,
                "source_files_before_exchange": file_digests(&source_before),
                "source_files": file_digests(&source_after),
                "receiver_files_before_exchange": file_digests(&receiver_before),
                "receiver_files": file_digests(&receiver_after),
            }),
        );
        return;
    }
    // Missing completion is pending uncertainty; observation never repairs it.
    let result_path = destination.join(result_name);
    let held = root.0.join("original-result");
    fs::rename(&result_path, &held).unwrap();
    let pending = receiver
        .acquire_known_access(&receiver_session, receiver_current(), checks(), None)
        .unwrap();
    assert_eq!(
        receiver.known_access_view(&pending).unwrap().rows[0].stage,
        KnownAccessStage::ImportPending
    );
    assert!(!result_path.exists());
    let retained_acceptance = receiver
        .acquire_known_access(
            &receiver_session,
            receiver_current(),
            checks(),
            Some(&observation),
        )
        .unwrap();
    let retained_view = receiver.known_access_view(&retained_acceptance).unwrap();
    assert!(!retained_view.local_records_complete);
    assert_eq!(
        retained_view.rows[0].stage,
        KnownAccessStage::LocalInactiveAcceptance
    );
    assert!(!retained_view.rows[0].originals_available);
    assert_eq!(retained_view.rows[0].observed, view.rows[0].observed);
    fs::rename(held, &result_path).unwrap();
    let publication_path = directory.join(publication_name);
    let held_publication = root.0.join("original-publication");
    fs::rename(&publication_path, &held_publication).unwrap();
    let retained_publication = wallet
        .acquire_known_access(
            &session,
            source_current(),
            checks(),
            Some(&source_observation),
        )
        .unwrap();
    let retained_source = wallet.known_access_view(&retained_publication).unwrap();
    assert!(!retained_source.local_records_complete);
    assert_eq!(
        retained_source.rows[0].stage,
        KnownAccessStage::LocallyPublished
    );
    assert!(!retained_source.rows[0].originals_available);
    assert_eq!(
        retained_source.rows[0].observed,
        source_view.rows[0].observed
    );
    fs::rename(held_publication, publication_path).unwrap();
    // Corrupt an original byte, preserving the exact admitted original for
    // restoration. This is a negative DATA case, never new acceptance.
    let original = fs::read(&result_path).unwrap();
    let mut tampered = original.clone();
    tampered[0] ^= 1;
    fs::write(&result_path, tampered).unwrap();
    let failed = receiver
        .acquire_known_access(
            &receiver_session,
            receiver_current(),
            checks(),
            Some(&observation),
        )
        .unwrap();
    assert!(receiver.known_access_view(&failed).unwrap().refresh_failed);
    assert!(
        !receiver
            .known_access_view(&failed)
            .unwrap()
            .local_records_complete
    );
    assert!(!receiver.known_access_view(&failed).unwrap().rows[0].originals_available);
    // Retained authenticated facts keep their original cut; failure cannot
    // turn them into an empty history or establish revocation.
    assert_eq!(
        receiver.known_access_view(&failed).unwrap().rows[0].reference,
        view.rows[0].reference
    );
    fs::write(&result_path, original).unwrap();
    // Bound directory work even when unrelated entries dominate discovery;
    // retain the prior row and expose the shared coverage gap.
    let noise: Vec<_> = (0..513)
        .map(|i| destination.join(format!(".s07-disposable-noise-{i}")))
        .collect();
    for path in &noise {
        fs::write(path, []).unwrap();
    }
    let limited = receiver
        .acquire_known_access(
            &receiver_session,
            receiver_current(),
            checks(),
            Some(&observation),
        )
        .unwrap();
    let limited_view = receiver.known_access_view(&limited).unwrap();
    assert!(limited_view.limit_reached && !limited_view.local_records_complete);
    assert_eq!(limited_view.rows[0].reference, view.rows[0].reference);
    for path in noise {
        fs::remove_file(path).unwrap();
    }
    let current_path = destination.join("vault-v1/CURRENT");
    let original_current = fs::read(&current_path).unwrap();
    let mut corrupt_current = original_current.clone();
    corrupt_current[0] ^= 1;
    fs::write(&current_path, corrupt_current).unwrap();
    assert!(
        receiver
            .authorize_known_access_publication(&observation)
            .is_err()
    );
    fs::write(&current_path, original_current).unwrap();
    receiver
        .lifecycle_handle()
        .notify(LifecycleEvent::ManualLock)
        .unwrap();
    assert!(receiver.known_access_view(&observation).is_err());
    assert!(
        receiver
            .authorize_known_access_publication(&observation)
            .is_err()
    );
    receiver.close().unwrap();
    wallet.close().unwrap();
    cold(&root.0, &destination, None);
}

fn cold(root: &Path, destination: &Path, password_file: Option<&Path>) {
    use std::{
        collections::BTreeSet,
        os::unix::process::CommandExt,
        process::{Command, Stdio},
    };
    let exe = std::env::current_exe().unwrap();
    let mut libraries = BTreeSet::new();
    for path in [&exe, &root.join("crypto"), &root.join("scopes")] {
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
            "--tmpfs",
            "/dev/shm",
            "--tmpfs",
            "/tmp",
            "--ro-bind",
        ])
        .arg(&exe)
        .arg("/runtime/test");
    for library in libraries {
        command
            .arg("--ro-bind")
            .arg(fs::canonicalize(&library).unwrap())
            .arg(library);
    }
    for (from, to) in [
        (root.join("crypto"), "/runtime/crypto"),
        (root.join("scopes"), "/runtime/scopes"),
    ] {
        command.arg("--ro-bind").arg(from).arg(to);
    }
    // Exchange custody authenticates its absolute native root; remount the
    // receiver at that same path while exposing none of its source siblings.
    command.arg("--bind").arg(destination).arg(destination);
    command
        .arg("--setenv")
        .arg("CEC_S07_DESTINATION")
        .arg(destination);
    command
        .arg("--ro-bind")
        .arg(root.join("expected-row"))
        .arg("/expected-row");
    if let Some(path) = password_file {
        command.arg("--ro-bind").arg(path).arg("/receiver-password");
    }
    command.args([
        "--chdir",
        "/scratch",
        "--",
        "/runtime/test",
        "cold_known_access_child",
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
    let output = command.output().unwrap();
    if !output.status.success() {
        for (name, bytes) in [
            ("cold.stdout", output.stdout.as_slice()),
            ("cold.stderr", output.stderr.as_slice()),
        ] {
            let path = root.join(name);
            fs::write(&path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        }
    }
    assert!(
        output.status.success(),
        "source-denied cold Known Access child failed"
    );
    assert!(
        output
            .stdout
            .windows(b"1 passed; 0 failed".len())
            .any(|v| v == b"1 passed; 0 failed")
    );
}

#[test]
#[ignore = "source-denied cold parent sandbox only"]
fn cold_known_access_child() {
    assert!(!Path::new("/media").exists() && !Path::new("/home").exists());
    let destination = std::env::var_os("CEC_S07_DESTINATION").unwrap();
    let directory = Path::new(&destination);
    let siblings = directory.parent().unwrap();
    for excluded in [
        "custody",
        "source.password",
        "paired.cec",
        "view.age",
        "nd1",
    ] {
        assert!(!siblings.join(excluded).exists());
    }
    let loaded = Path::new("/receiver-password")
        .exists()
        .then(|| Zeroizing::new(fs::read("/receiver-password").unwrap()));
    let current = || match &loaded {
        Some(value) => password(value),
        None => current(),
    };
    let before = files(directory);
    let (wallet, session) = NativeWallet::begin_open(directory, [70; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    use cec_wallet::native_session::{KnownAccessRole, KnownAccessStage};
    let helpers = cec_disclosure::account_view::PinnedHelpers::pin(
        Path::new("/runtime/crypto"),
        pin_digest(CRYPTO_SHA),
        Path::new("/runtime/scopes"),
        pin_digest(SCOPES_SHA),
    )
    .unwrap();
    let checker = cec_wallet::wallet_recovery_package::OfflineChecker {
        worker: cec_wallet::pndr_recovery_kit::ArchiveWorkerPin {
            path: PathBuf::from("/runtime/unused"),
            sha256: [0; 32],
        },
        workspace: PathBuf::from("/scratch"),
    };
    let observation = wallet
        .acquire_known_access(
            &session,
            current(),
            ExchangeCheckers {
                checker: &checker,
                helpers: Some(&helpers),
            },
            None,
        )
        .unwrap();
    wallet
        .authorize_known_access_publication(&observation)
        .unwrap();
    let view = wallet.known_access_view(&observation).unwrap();
    assert_eq!(view.rows.len(), 1);
    let expected = fs::read("/expected-row").unwrap();
    assert_eq!(expected.len(), 96);
    assert_eq!(view.rows[0].reference.as_slice(), &expected[..32]);
    let detail = wallet
        .known_access_detail(&observation, view.rows[0].reference)
        .unwrap();
    assert_eq!(detail.original_request_id.as_slice(), &expected[32..64]);
    assert_eq!(detail.capture.unwrap().as_slice(), &expected[64..]);
    assert_eq!(view.rows[0].role, KnownAccessRole::FullWallet);
    assert_eq!(
        view.rows[0].stage,
        KnownAccessStage::LocalInactiveAcceptance
    );
    for _ in 0..3 {
        wallet.known_access_view(&observation).unwrap();
    }
    wallet
        .lifecycle_handle()
        .notify(LifecycleEvent::ManualLock)
        .unwrap();
    assert!(wallet.known_access_view(&observation).is_err());
    wallet.close().unwrap();
    assert_eq!(files(directory), before);
}

#[test]
#[ignore = "explicit independent acquisition and byte audit of an S16 fixture"]
fn s16_audit_known_access() {
    use cec_disclosure::{account_view::PinnedHelpers, bounded_worker::PinnedSealWorker};
    use cec_wallet::native_session::{KnownAccessDirection, KnownAccessRole};

    let path = |key| PathBuf::from(std::env::var_os(key).unwrap());
    let directory = path("CEC_S16_AUDIT_DIR");
    let helper_dir = path("CEC_S16_AUDIT_HELPERS");
    let workspace = path("CEC_S16_AUDIT_SCRATCH");
    let output = path("CEC_S16_AUDIT_OUTPUT");
    assert!(directory.is_absolute() && helper_dir.is_absolute() && workspace.is_absolute());
    let (vault, direction) = match std::env::var("CEC_S16_AUDIT_SIDE").unwrap().as_str() {
        "source" => ([1; 32], KnownAccessDirection::Outgoing),
        "receiver" => ([70; 32], KnownAccessDirection::Incoming),
        _ => panic!("select an exact fixture side"),
    };
    let password_input: Box<dyn Read> = match std::env::var_os("CEC_S16_AUDIT_PASSWORD_FILE") {
        Some(path) => Box::new(fs::File::open(path).unwrap()),
        None => Box::new(std::io::stdin()),
    };
    let mut loaded = Zeroizing::new(Vec::new());
    password_input.take(65).read_to_end(&mut loaded).unwrap();
    assert!(loaded.len() == 64 && loaded.iter().all(u8::is_ascii_hexdigit));

    let helpers = PinnedHelpers::pin(
        &helper_dir.join("crypto"),
        pin_digest(CRYPTO_SHA),
        &helper_dir.join("scopes"),
        pin_digest(SCOPES_SHA),
    )
    .unwrap();
    let archive = ArchiveWorkerPin {
        path: helper_dir.join("archive"),
        sha256: pin_digest(ARCHIVE_SHA),
    };
    PinnedSealWorker::pin(&archive.path, archive.sha256)
        .unwrap_or_else(|_| panic!("S16 audit archive helper pin refused"));
    let checker = OfflineChecker {
        worker: archive,
        workspace,
    };
    let before = files(&directory);
    let (wallet, session) = NativeWallet::begin_open(&directory, vault)
        .unwrap()
        .open_methods(password(&loaded))
        .unwrap();
    let observation = wallet
        .acquire_known_access(
            &session,
            password(&loaded),
            ExchangeCheckers {
                checker: &checker,
                helpers: Some(&helpers),
            },
            None,
        )
        .unwrap();
    let mut evidence = observation_evidence(&wallet, &observation);
    let view = wallet.known_access_view(&observation).unwrap();
    assert_eq!(view.rows.len(), 1);
    assert_eq!(view.rows[0].direction, direction);
    assert_eq!(view.rows[0].role, KnownAccessRole::FullWallet);
    wallet.close().unwrap();
    let after = files(&directory);
    assert_eq!(after, before);
    evidence["files"] = json!(file_digests(&after));
    private_json(&output, &evidence);
}
