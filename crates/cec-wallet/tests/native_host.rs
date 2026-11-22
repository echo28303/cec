//! External consumer: links the normal library, never includes wallet sources.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_wallet::{
    native_local_node::{self, Availability},
    native_session::{LifecycleEvent, NativeWallet},
    protected_setup::{Credential, MethodChange, ProtectedSetup, Protection},
};
use std::{fs, os::unix::fs::DirBuilderExt, path::PathBuf};

struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn password() -> Credential<'static> {
    Credential::Password {
        slot: [2; 16],
        password: b"a",
    }
}

#[test]
fn normal_library_password_current_approval_and_revoked_projection() {
    assert_eq!(
        native_local_node::availability(),
        if cfg!(target_arch = "x86_64") {
            Availability::NonSigningNodeUnavailable
        } else {
            Availability::UnsupportedHost
        },
    );
    let root = Scratch(std::env::temp_dir().join(format!(
            "cec-native-host-{}-{}",
            std::process::id(),
            cec_wallet::wallet_recovery_package::portable::random_package_id()
                .map(hex::encode)
                .unwrap()
        )));
    fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
    let directory = root.0.join("custody");
    drop(
        ProtectedSetup::create(
            &directory,
            [1; 32],
            Protection::Password {
                slot: [2; 16],
                password: b"a",
            },
            [3; 32],
            [4; 32],
            "host check",
        )
        .unwrap(),
    );
    let opening = NativeWallet::begin_open(&directory, [1; 32]).unwrap();
    let lifecycle = opening.lifecycle_handle();
    assert!(!lifecycle.notify(LifecycleEvent::Minimize).unwrap());
    let (mut wallet, session) = opening.open_methods(password()).unwrap();
    assert!(wallet.timers().idle.is_none() && wallet.timers().maximum.is_none());
    // A failed independent opening cannot revoke the surviving session.
    assert!(
        NativeWallet::begin_open(&directory, [1; 32])
            .unwrap()
            .open_methods(Credential::Password {
                slot: [2; 16],
                password: b"wrong"
            })
            .is_err()
    );
    let action = wallet
        .preview_method(
            &session,
            [5; 32],
            MethodChange::AddPassword {
                slot: [6; 16],
                password: b"b",
            },
        )
        .unwrap();
    assert!(wallet.method_display(&session, &action).is_ok());
    assert!(
        wallet
            .change_method(
                &session,
                &action,
                Credential::Password {
                    slot: [2; 16],
                    password: b"wrong"
                }
            )
            .is_err()
    );
    wallet.change_method(&session, &action, password()).unwrap();
    assert!(wallet.method_display(&session, &action).is_err());
    let (mut reopened, live) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(Credential::Password {
            slot: [6; 16],
            password: b"b",
        })
        .unwrap();
    let action = reopened
        .preview_method(
            &live,
            [7; 32],
            MethodChange::ReplacePassword {
                slot: [2; 16],
                password: b"c",
            },
        )
        .unwrap();
    assert!(reopened.method_display(&live, &action).is_ok());
    assert!(
        reopened
            .lifecycle_handle()
            .notify(LifecycleEvent::ManualLock)
            .unwrap()
    );
    assert!(reopened.method_display(&live, &action).is_err());
    assert!(reopened.change_method(&live, &action, password()).is_err());
    reopened.close().unwrap();
    wallet.close().unwrap();
}

/// One ordinary host composition. Installed networks and private drafts here
/// are local DATA; no financial runtime or receiving capability is constructed.
#[cfg(feature = "pndr-local-network-candidate")]
mod composed {
    use super::*;
    use cec_wallet::{
        native_network::{
            AccountRoute, DraftFields, InstalledNetwork, NativeNetwork, NetworkConfiguration,
            NetworkKind, ReleaseDefault,
        },
        native_session::{PersonalRecordsView, PersonalValueView},
        native_setup::{BackupAdvice, NativeSetup, ProtectionChoice, SetupIntent, Stage},
        personal_records::{PersonalMutation, PersonalValue},
        wallet_accounts::{AccountBinding, AccountContext},
    };
    use serde::{Deserialize, Serialize};
    use std::{
        io::Write,
        os::unix::fs::OpenOptionsExt,
        path::Path,
        process::{Child, Command, Stdio},
        time::{Duration, Instant},
    };
    use zeroize::Zeroizing;

    type Id = [u8; 32];
    const SLOT: [u8; 16] = [15; 16];
    const A: Id = [21; 32];
    const B: Id = [22; 32];
    const NOTE: Id = [31; 32];
    const DRAFT: Id = [32; 32];
    const DRAFT_REVISION: Id = [33; 32];
    const NOTE_TEXT: &str = "S15_PRIVATE_ORIGINAL_NOTE_CANARY";
    const MEMO: &str = "S15_PRIVATE_LOCAL_DRAFT_CANARY";

    struct FixtureDirectory(PathBuf);
    impl Drop for FixtureDirectory {
        fn drop(&mut self) {
            if std::thread::panicking() {
                eprintln!("S15 failed fixture retained: {}", self.0.display());
            } else {
                fs::remove_dir_all(&self.0).unwrap();
            }
        }
    }
    fn random() -> Id {
        cec_wallet::wallet_recovery_package::portable::random_package_id().unwrap()
    }
    fn credential(password: &[u8]) -> Credential<'_> {
        Credential::Password {
            slot: SLOT,
            password,
        }
    }
    fn private_write(path: &Path, bytes: &[u8]) -> fs::File {
        let mut file = fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
        file
    }
    fn context(network: u8) -> AccountContext {
        AccountContext {
            network: [network; 32],
            configuration: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
        }
    }
    fn configuration() -> NetworkConfiguration {
        NetworkConfiguration::new(
            vec![
                InstalledNetwork {
                    id: A,
                    label: "S15 development A DATA".into(),
                    context: context(1),
                    kind: NetworkKind::Mainnet,
                    enabled: true,
                    release_qualified: true,
                },
                InstalledNetwork {
                    id: B,
                    label: "S15 development B DATA".into(),
                    context: context(11),
                    kind: NetworkKind::Testnet,
                    enabled: true,
                    release_qualified: true,
                },
            ],
            ReleaseDefault::Production { mainnet: A },
        )
        .unwrap()
    }
    fn binding() -> AccountBinding {
        let context = context(1);
        AccountBinding {
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: [23; 32],
                version: 1,
                genesis: context.genesis,
                configuration: context.configuration,
                profile: context.profile,
            },
            context,
        }
    }
    fn draft() -> DraftFields {
        // An unfinished private draft needs no signed destination, quote or
        // payment. Editing it grants no authority to execute its terms.
        DraftFields {
            rows: vec![],
            memo: MEMO.into(),
            private_note: String::new(),
            request_id: None,
            fee: 0,
        }
    }
    #[derive(Serialize, Deserialize)]
    struct Expected {
        setup: Id,
        vault: Id,
        owner: Id,
        allocation: cec_wallet_catalog::Receipt,
        note_revision: Id,
    }
    fn note_mutation() -> PersonalMutation {
        PersonalMutation {
            request_id: [34; 32],
            record_id: NOTE,
            expected_parent: None,
            value: Some(PersonalValue::Note {
                // Root-only custody has no initialized financial backend for
                // a PersonalAccount. This note belongs to its original wallet;
                // only the S11 draft below uses a configured AccountRoute.
                account: None,
                text: NOTE_TEXT.into(),
                categories: vec![],
            }),
        }
    }
    fn check_note(view: &PersonalRecordsView, expected: &Expected) {
        assert_eq!(view.summary.version, 2);
        assert_eq!(view.records.len(), 1);
        let row = &view.records[0];
        assert_eq!(row.id, NOTE);
        assert_eq!(row.revision, expected.note_revision);
        assert!(!row.conflicted);
        assert!(matches!(
            &row.value,
            Some(PersonalValueView::Note { account: None, text, categories })
                if text == NOTE_TEXT && categories.is_empty()
        ));
    }
    fn check_setup(setup: &NativeSetup) {
        let progress = setup.progress().unwrap();
        // The actual root-only record is Custody with missing context. Neither
        // installed network DATA nor a local allocation advances receiving.
        assert_eq!(progress.stage, Stage::Custody);
        assert!(progress.context_pending && !progress.pending_original);
        assert_eq!(progress.backup, BackupAdvice::Postponed);
        assert!(progress.next.is_none());
    }
    struct OwnedChild(Child);
    impl Drop for OwnedChild {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[test]
    fn composed_local_host_lock_and_fresh_child_reopen() {
        let root = FixtureDirectory(std::env::temp_dir().join(format!(
            "cec-s15-native-host-{}-{}",
            std::process::id(),
            hex::encode(random())
        )));
        fs::DirBuilder::new().mode(0o700).create(&root.0).unwrap();
        let directory = root.0.join("custody");
        let locator = root.0.join("setup");
        let password = Zeroizing::new(random().to_vec());
        drop(private_write(&root.0.join("credential"), &password));
        let setup_id = random();
        let vault = random();
        let allocation = random();
        let namespace = random();
        let intent = SetupIntent::create(
            setup_id,
            vault,
            allocation,
            namespace,
            &directory,
            "S15 disposable original",
            ProtectionChoice::Password { slot: SLOT },
        )
        .unwrap();
        let mut setup = NativeSetup::begin(&locator, intent).unwrap();
        assert_eq!(setup.progress().unwrap().stage, Stage::ContextPending);
        let mut custody = setup
            .create_root(
                Protection::Password {
                    slot: SLOT,
                    password: &password,
                },
                credential(&password),
            )
            .unwrap();
        let receipt = setup
            .allocate_initial(&mut custody, credential(&password))
            .unwrap();
        assert_eq!(receipt.command.request_id, allocation);
        assert_eq!(receipt.path.network_namespace, namespace);
        let owner = setup.public_owner(&custody).unwrap();
        drop(custody);

        // Owner-provided first-use transitions advance CURRENT. Initialize the
        // personal/copy stores before pinning S11 and release custody leases
        // between each opener. No account runtime is ever opened.
        let (mut initializing, initial_session) = NativeWallet::begin_open(&directory, vault)
            .unwrap()
            .open_methods(credential(&password))
            .unwrap();
        let personal = initializing
            .open_personal_records(&initial_session, credential(&password))
            .unwrap();
        let copies = initializing
            .open_copy_records(&initial_session, credential(&password))
            .unwrap();
        drop(personal);
        drop(copies);
        initializing.close().unwrap();

        let mut custody = ProtectedSetup::open(&directory, vault, credential(&password)).unwrap();
        let mut network =
            NativeNetwork::open(&mut custody, credential(&password), configuration()).unwrap();
        setup
            .acquire_custody(&mut custody, credential(&password))
            .unwrap();
        assert_eq!(setup.public_owner(&custody).unwrap(), owner);
        assert!(
            setup
                .allocate_initial(&mut custody, credential(&password))
                .unwrap()
                == receipt
        );
        let route = AccountRoute::authenticate(&custody, &binding()).unwrap();
        drop(custody);
        let (mut wallet, session) = NativeWallet::begin_open(&directory, vault)
            .unwrap()
            .open_methods(credential(&password))
            .unwrap();
        let records = wallet
            .open_personal_records(&session, credential(&password))
            .unwrap();
        let mut copies = wallet
            .open_copy_records(&session, credential(&password))
            .unwrap();
        network.attach_native(&wallet, &session).unwrap();
        let mut expected = Expected {
            setup: setup_id,
            vault,
            owner,
            allocation: receipt,
            note_revision: [0; 32],
        };
        let note = note_mutation();
        let personal = wallet
            .mutate_personal_records(&session, &records, &note)
            .unwrap();
        expected.note_revision = personal.records[0].revision;
        check_note(&personal, &expected);
        setup
            .postpone(&wallet, &session, &mut copies, [35; 32])
            .unwrap();
        check_setup(&setup);
        let postponed = wallet.copy_list(&session, &copies).unwrap();
        assert!(postponed.postponed && postponed.copies.is_empty());
        assert!(postponed.pending_operation.is_none());
        network
            .edit_draft(
                &network.token().unwrap(),
                &route,
                DRAFT,
                None,
                DRAFT_REVISION,
                draft(),
            )
            .unwrap();
        network.enable_testnet([36; 32], true).unwrap();
        let old_token = network.token().unwrap();
        network.select([37; 32], B).unwrap();
        network.select([38; 32], A).unwrap();
        assert!(network.publish(&old_token, || ()).is_err());
        network.sample_current().unwrap();
        let token = network.token().unwrap();
        let saved = network.draft(&token, &route, DRAFT).unwrap();
        assert_eq!(saved.revision, DRAFT_REVISION);
        assert!(saved.parent.is_none() && saved.fields == draft());
        let visible = network.cached_view().unwrap();
        assert_eq!(visible.selected, A);
        assert!(visible.available && visible.account_facts_loading);
        assert!(!visible.imported_routes_supported);

        // Cached DTOs cannot retract themselves. Conceal the host's acquired
        // display data before notifying the owners and waiting for cleanup.
        drop(personal);
        drop(postponed);
        drop(saved);
        drop(visible);

        // The host fans Lock to every independent lifecycle owner. Network,
        // personal and copies are attached to this same native session, so its
        // notification revokes their publications and actions together.
        setup.lifecycle_handle().lock();
        assert!(
            wallet
                .lifecycle_handle()
                .notify(LifecycleEvent::ManualLock)
                .unwrap()
        );
        assert!(setup.progress().is_err());
        assert!(wallet.personal_records(&session, &records).is_err());
        assert!(
            wallet
                .mutate_personal_records(&session, &records, &note)
                .is_err()
        );
        assert!(wallet.copy_list(&session, &copies).is_err());
        assert!(
            wallet
                .postpone_copy_verification(&session, &mut copies, [39; 32])
                .is_err()
        );
        assert!(network.cached_view().is_err());
        assert!(
            network
                .publish(&token, || panic!("late publication executed"))
                .is_err()
        );
        assert!(network.draft(&token, &route, DRAFT).is_err());
        assert!(
            network
                .edit_draft(
                    &token,
                    &route,
                    DRAFT,
                    Some(DRAFT_REVISION),
                    [40; 32],
                    draft()
                )
                .is_err()
        );
        assert!(network.select([41; 32], B).is_err());
        assert!(wallet.finish_pending_cleanup().unwrap().is_none());
        drop(network);
        drop(route);
        drop(records);
        drop(copies);
        drop(setup);
        wallet.close().unwrap();
        drop(session);
        drop(private_write(
            &root.0.join("expected.json"),
            &serde_json::to_vec(&expected).unwrap(),
        ));
        drop(password);

        // Only a private native fixture path crosses this process boundary;
        // no session, token, approval or live custody capability is serialized.
        let stdout = private_write(&root.0.join("child.stdout"), b"");
        let stderr = private_write(&root.0.join("child.stderr"), b"");
        let mut child = OwnedChild(
            Command::new(std::env::current_exe().unwrap())
                .args([
                    "--ignored",
                    "--exact",
                    "composed::composed_local_host_cold_child",
                    "--nocapture",
                ])
                .env("CEC_S15_HOST_FIXTURE", &root.0)
                .stdout(Stdio::from(stdout))
                .stderr(Stdio::from(stderr))
                .spawn()
                .unwrap(),
        );
        let deadline = Instant::now() + Duration::from_secs(120);
        let status = loop {
            if let Some(status) = child.0.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < deadline,
                "S15 cold child timed out; diagnostics retained"
            );
            std::thread::sleep(Duration::from_millis(25));
        };
        assert!(
            status.success(),
            "S15 cold child failed; private diagnostics retained"
        );
        let output = fs::read_to_string(root.0.join("child.stdout")).unwrap();
        assert!(output.contains("S15_COLD PASS") && output.contains("1 passed"));
        println!(
            "S15_HOST PASS original_custody=1 lifecycle_lock=1 cold_child=1 financial_runtime=0 network_services=0 receiving_ready=0"
        );
    }

    #[test]
    #[ignore = "spawned by composed_local_host_lock_and_fresh_child_reopen with private fixture"]
    fn composed_local_host_cold_child() {
        let root = PathBuf::from(std::env::var_os("CEC_S15_HOST_FIXTURE").unwrap());
        let expected: Expected =
            serde_json::from_slice(&fs::read(root.join("expected.json")).unwrap()).unwrap();
        let password = Zeroizing::new(fs::read(root.join("credential")).unwrap());
        let directory = root.join("custody");
        assert!(
            NativeWallet::begin_open(&directory, expected.vault)
                .unwrap()
                .open_methods(credential(b"wrong S15 password"))
                .is_err()
        );
        let mut setup = NativeSetup::open(&root.join("setup")).unwrap();
        assert_eq!(setup.intent().setup_id(), expected.setup);
        let mut custody =
            ProtectedSetup::open(&directory, expected.vault, credential(&password)).unwrap();
        setup
            .acquire_custody(&mut custody, credential(&password))
            .unwrap();
        assert_eq!(setup.public_owner(&custody).unwrap(), expected.owner);
        assert!(
            setup
                .allocate_initial(&mut custody, credential(&password))
                .unwrap()
                == expected.allocation
        );
        let mut network =
            NativeNetwork::open(&mut custody, credential(&password), configuration()).unwrap();
        let route = AccountRoute::authenticate(&custody, &binding()).unwrap();
        drop(custody);
        let (mut wallet, session) = NativeWallet::begin_open(&directory, expected.vault)
            .unwrap()
            .open_methods(credential(&password))
            .unwrap();
        let records = wallet
            .open_personal_records(&session, credential(&password))
            .unwrap();
        let mut copies = wallet
            .open_copy_records(&session, credential(&password))
            .unwrap();
        setup
            .refresh_copies(&wallet, &session, &mut copies)
            .unwrap();
        check_setup(&setup);
        check_note(
            &wallet.personal_records(&session, &records).unwrap(),
            &expected,
        );
        let postponed = wallet.copy_list(&session, &copies).unwrap();
        assert!(postponed.postponed && postponed.copies.is_empty());
        assert!(postponed.pending_operation.is_none());
        network.attach_native(&wallet, &session).unwrap();
        network.sample_current().unwrap();
        let visible = network.cached_view().unwrap();
        assert_eq!(visible.selected, A);
        assert!(visible.available && visible.testnet_enabled && visible.account_facts_loading);
        let token = network.token().unwrap();
        let saved = network.draft(&token, &route, DRAFT).unwrap();
        assert_eq!(saved.revision, DRAFT_REVISION);
        assert!(saved.parent.is_none() && saved.fields == draft());
        drop(saved);
        drop(visible);
        drop(postponed);
        setup.lifecycle_handle().lock();
        assert!(
            wallet
                .lifecycle_handle()
                .notify(LifecycleEvent::ManualLock)
                .unwrap()
        );
        assert!(setup.progress().is_err());
        assert!(network.publish(&token, || ()).is_err());
        assert!(wallet.personal_records(&session, &records).is_err());
        assert!(wallet.copy_list(&session, &copies).is_err());
        wallet.finish_pending_cleanup().unwrap();
        drop(network);
        drop(route);
        drop(records);
        drop(copies);
        drop(setup);
        wallet.close().unwrap();
        println!(
            "S15_COLD PASS fresh_auth=1 original_setup_root_allocation=1 personal_revision=1 postponed=1 draft_selection=1 restored_live_capabilities=0 receiving_ready=0 financial_runtime=0"
        );
    }
}
