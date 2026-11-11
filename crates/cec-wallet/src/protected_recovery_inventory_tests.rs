//! Fresh view-only cryptographic fixture. No chain, actor, financial proof,
//! provider registration, restoration or retained campaign input is exercised.
use super::*;
use crate::{
    native_session::{MaterialState, NativeWallet, RecoveryEvidence, RecoveryOrigin},
    personal_records::{PersonalAccount, PersonalMutation, PersonalValue},
    pndr_recovery_kit::ArchiveWorkerPin,
    selected_spending,
    wallet_recovery_package::{
        OfflineChecker,
        portable::{self, MethodDescriptor, MethodMaterial, PortablePlan},
    },
};
use cec_disclosure::{
    account_view::{
        self as view, Content, Delivery, ImportExpectations, NativeContext, PinnedHelpers,
        ReadScope,
    },
    bounded_worker::{self, Limits, PinnedSealWorker},
};
use ed25519_dalek::{Signer, SigningKey};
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
// Source paths are installation inputs. Hashes bind compatible existing helper
// builds; copying freezes executable bytes without changing mutable build files.
fn helper(root: &Path, variable: &str, name: &str, expected: &str) -> (PathBuf, Id) {
    let source =
        PathBuf::from(std::env::var_os(variable).expect("explicit S01 public helper required"));
    let bytes = fs::read(source).unwrap();
    let digest: Id = Sha256::digest(&bytes).into();
    assert_eq!(hex::encode(digest), expected);
    let path = root.join(name);
    fs::write(&path, bytes).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o500)).unwrap();
    (path, digest)
}
fn delivery(worker: &PinnedSealWorker) -> (Zeroizing<[u8; 32]>, Vec<u8>) {
    let response = bounded_worker::exchange(
        worker,
        b"PNDRNAMF\x01\x01",
        Instant::now() + Duration::from_secs(30),
        Limits {
            input: 10,
            output: 1248,
            diagnostic: 4096,
        },
        &[],
    )
    .unwrap_or_else(|error| panic!("S01 ND1 helper refused: {:?}", error.kind()))
    .into_stdout();
    assert_eq!(response.len(), 1248);
    (
        Zeroizing::new(response[..32].try_into().unwrap()),
        response[32..].to_vec(),
    )
}
fn signed(key: &SigningKey, domain: &[u8], mut body: Vec<u8>) -> Vec<u8> {
    let mut message = domain.to_vec();
    message.push(1);
    message.extend((body.len() as u32).to_be_bytes());
    message.extend(&body);
    body.extend(key.sign(&message).to_bytes());
    body
}
// These are untrusted fixture inputs, with real test-only native signatures.
// The unchanged owning scope and crypto helpers validate every encoded byte;
// constructing them here does not create a validated handle or enrolled scope.
fn scopes() -> Vec<ReadScope> {
    (0..4)
        .map(|i| {
            let domain = (i % 2) as u8;
            let key = SigningKey::from_bytes(&[51 + domain; 32]);
            let public_key = key.verifying_key().to_bytes();
            let service: Id =
                Sha256::digest([b"CEC-PNDR-S09-SERVICE\x01".as_slice(), &public_key].concat())
                    .into();
            let namespace = [21 + i as u8; 32];
            let mut read = b"PNDRS09C\x03".to_vec();
            for id in [[1; 32], service, namespace, [8; 32]] {
                read.extend(id);
            }
            read.push(2);
            read.extend(16u32.to_be_bytes());
            read.extend(1024u64.to_be_bytes());
            read.extend(64u32.to_be_bytes());
            read.extend(1u64.to_be_bytes());
            assert_eq!(read.len(), 162);
            let mut discover = b"PNDRS11C\x01".to_vec();
            for id in [[1; 32], service, namespace, [4; 32], [7; 32]] {
                discover.extend(id);
            }
            discover.extend(1u64.to_be_bytes());
            discover.extend([1, 8]);
            assert_eq!(discover.len(), 179);
            ReadScope {
                role: 1 + (i / 2) as u8,
                domain,
                network: [1; 32],
                service,
                public_key,
                failure_domain: [10 + domain; 32],
                namespace,
                account: [5; 32],
                policy: [6; 32],
                catalog: [4; 32],
                configuration: [9; 32],
                max_events: 64,
                generation: 1,
                read: signed(&key, b"CEC-PNDR-S09-AUTH\x01", read),
                discover: signed(&key, b"CEC-PNDR-S11-AUTH\x01", discover),
            }
        })
        .collect()
}
fn references(pair: &[ReadScope]) -> (Id, Id) {
    let mut directory = b"PNDRS17-CONTACT-DIRECTORY\x01".to_vec();
    let mut policy = b"PNDRS17-CONTACT-POLICY\x01".to_vec();
    for s in pair {
        for id in [
            s.network,
            s.service,
            s.public_key,
            s.failure_domain,
            s.namespace,
            s.account,
            s.policy,
            s.catalog,
            s.configuration,
        ] {
            directory.extend(id);
        }
        directory.extend(s.max_events.to_be_bytes());
        for id in [s.account, s.policy, s.configuration] {
            policy.extend(id);
        }
        policy.extend(s.max_events.to_be_bytes());
    }
    (
        Sha256::digest(directory).into(),
        Sha256::digest(policy).into(),
    )
}
fn content(worker: &PinnedSealWorker) -> Content {
    let context = NativeContext {
        network: [1; 32],
        configuration: [2; 32],
        profile: [3; 32],
        genesis: [4; 32],
    };
    let mut owner = [0; 32];
    owner[0] = 9;
    let scopes = scopes();
    let (_, recovery) = delivery(worker);
    let deliveries = (1..=2)
        .map(|role| {
            let (seed, public) = delivery(worker);
            let issuer = cec_crypto::pndr_contacts::ContactIssuer::generate().unwrap();
            let root = issuer.public_key().contact_exchange_bytes();
            let (directory, policy) =
                references(&scopes[(role as usize - 1) * 2..role as usize * 2]);
            let mut bundle = b"PNDRS08B\x02".to_vec();
            bundle.extend(1u16.to_be_bytes());
            bundle.extend(root);
            for id in [
                context.network,
                context.configuration,
                context.profile,
                context.genesis,
            ] {
                bundle.extend(id);
            }
            bundle.extend(1u64.to_be_bytes());
            bundle.extend([0; 32]);
            bundle.extend(10u64.to_be_bytes());
            bundle.extend(20u64.to_be_bytes());
            bundle.push(4);
            bundle.extend(owner);
            bundle.extend(1u64.to_be_bytes());
            bundle.extend(public);
            bundle.extend(1u64.to_be_bytes());
            bundle.extend(&recovery);
            bundle.push(0);
            for suite in [0x647au16, 1, 3] {
                bundle.extend(suite.to_be_bytes());
            }
            for id in [directory, [6; 32], policy, [8; 32]] {
                bundle.extend(id);
            }
            bundle.push(1);
            assert_eq!(bundle.len(), cec_crypto::pndr_contacts::BUNDLE_BODY_LEN);
            bundle.extend(issuer.sign_bundle(&bundle).unwrap());
            Delivery {
                role,
                generation: 1,
                seed,
                contact_root: root,
                bundle,
            }
        })
        .collect();
    Content {
        owner,
        context,
        deliveries,
        scopes,
    }
}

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
    let (fixture, fixture_hash) = helper(
        &root.0,
        "CEC_S01_ND1_FIXTURE",
        "nd1",
        "be88fe429884c62b034a5137648372b05187e331650493d880d2e348503b61b3",
    );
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
    let plan = PortablePlan::new(
        portable::random_package_id().unwrap(),
        vec![MethodDescriptor::password([3; 16]).unwrap()],
    )
    .unwrap();
    let saved = root.0.join("full.cecrp");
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
        .export_composed_recovery(
            &session,
            action,
            current(),
            None,
            &checker,
            &helpers,
            |_, _, check| {
                check()?;
                Ok(vec![opening()])
            },
        )
        .unwrap();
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
    let package = portable::import_file_with_imports(
        &saved,
        &plan,
        opening(),
        &intended,
        &preview,
        &checker,
        &helpers,
    )
    .unwrap();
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
    wallet.close().unwrap();
    drop(personal);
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
