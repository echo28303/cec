//! Native admission components over genuine encrypted custody and Catalog.
//! Policy/base receipt DATA below is deliberately synthetic: these tests prove
//! the admission/refusal boundary, not saved package verification or recovery.
use super::*;
use crate::protected_setup::Protection;
use cec_disclosure::account_view::PinnedHelpers;
use cec_wallet_catalog::{
    Action, BackendReference, Command, ImportCommand, ImportMetadata, ImportedIdentity,
    ImportedOrigin,
};
use cec_wallet_keys::DerivationVersion;
use std::{fs, os::unix::fs::PermissionsExt};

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
        password: b"s04-native-admission-component",
    }
}
fn setup() -> (Scratch, NativeWallet, Session, CopyRecords, BackupPolicy) {
    let root = Scratch(std::env::temp_dir().join(format!(
        "cec-s04-native-admission-{}-{}",
        std::process::id(),
        hex::encode(random().unwrap())
    )));
    crate::secret_store::create_private_dir(&root.0).unwrap();
    let directory = root.0.join("custody");
    let mut custody = ProtectedSetup::create(
        &directory,
        [1; 32],
        Protection::Password {
            slot: [2; 16],
            password: b"s04-native-admission-component",
        },
        [3; 32],
        [4; 32],
        "uncovered derived account",
    )
    .unwrap();
    custody.allocate_initial_catalog(current()).unwrap();
    drop(custody);
    let (mut wallet, session) = NativeWallet::begin_open(&directory, [1; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    drop(wallet.open_personal_records(&session, current()).unwrap());
    let copies = wallet.open_copy_records(&session, current()).unwrap();
    let policy = wallet.open_backup_policy(&session, current()).unwrap();
    (root, wallet, session, copies, policy)
}
fn unused_helpers(root: &Path) -> (OfflineChecker, PinnedHelpers) {
    // Pinned, inert fixture executable. Reaching it would not validate a
    // package; the tested scope refusals must precede any helper invocation.
    let helper = root.join("unused-helper");
    let bytes = fs::read("/usr/bin/true").unwrap();
    fs::write(&helper, &bytes).unwrap();
    fs::set_permissions(&helper, fs::Permissions::from_mode(0o500)).unwrap();
    let digest = Sha256::digest(&bytes).into();
    let helpers = PinnedHelpers::pin(&helper, digest, &helper, digest).unwrap();
    let checker = OfflineChecker {
        worker: crate::pndr_recovery_kit::ArchiveWorkerPin {
            path: helper,
            sha256: digest,
        },
        workspace: root.to_owned(),
    };
    (checker, helpers)
}
fn enroll_component_policy(
    wallet: &NativeWallet,
    session: &Session,
    policy: &mut BackupPolicy,
    directory: &Path,
) {
    crate::secret_store::create_private_dir(directory).unwrap();
    let cut = policy.source.current().unwrap();
    let frozen = FrozenDestination::capture(&directory.join("unused.cecrp")).unwrap();
    let t = Terms {
        version: 1,
        custody_generation: wallet.configuration_generation,
        scope: cut.scope,
        baseline_change: cut.change,
        base_copy: [5; 32],
        base_verification: CopyVerificationViewData {
            operation: [6; 32],
            time: 12345,
            slot: [7; 16],
        },
        base_expectations: [8; 32],
        imports: vec![],
        uncovered: vec![],
        directory: directory.to_owned(),
        device: frozen.device,
        inode: frozen.inode,
        slot: [7; 16],
        salt: [9; 16],
        credential: [10; 32],
    };
    let terms = encoded(&t).unwrap();
    let parent = policy.snapshot.digest();
    let binding = hash(
        b"CEC-S04-POLICY-APPROVAL-v1\0",
        &encoded(&([11; 32], [12; 32], parent, &terms)).unwrap(),
    );
    let preview = wallet
        .authority
        .preview_local(session, LocalAction::BackupPolicy, &binding)
        .unwrap();
    let enrollment = BackupPolicyEnrollment {
        consent: BackupPolicyConsent {
            root_bearing: true,
            wallet_notes_only: true,
            derived: cut.accounts.clone(),
            imported_contexts: vec![],
            destination: directory.to_owned(),
            method: OpeningMethod::Password,
            maximum_captures: 4,
            maximum_locations: 32,
            maximum_copy_operations: 256,
            maximum_policy_originals: 4,
            copy_plaintext_bytes: 64 * 1024 * 1024,
            policy_plaintext_bytes: 16 * 1024 * 1024,
        },
        session: session.clone(),
        preview,
        request: [11; 32],
        policy: [12; 32],
        parent,
        terms,
        binding,
    };
    let grant = wallet
        .authorize_sensitive(session, enrollment.authorization_preview(), current())
        .unwrap();
    wallet
        .enroll_backup_policy(session, policy, &enrollment, &grant)
        .unwrap();
}
#[test]
fn native_policy_admission_refuses_authenticated_context_roster_and_new_import() {
    for substitution in 0..3 {
        let (root, wallet, session, mut copies, mut policy) = setup();
        let destination = root.0.join("approved-backups");
        enroll_component_policy(&wallet, &session, &mut policy, &destination);
        let approved = wallet.backup_policy_view(&session, &policy).unwrap();
        let custody = ProtectedSetup::open(&root.0.join("custody"), [1; 32], current()).unwrap();
        let mut catalog = custody.continuity_catalog().unwrap();
        let identity = catalog.identity().unwrap();
        match substitution {
            0 => {
                let path = catalog.accounts().unwrap()[0].path;
                catalog
                    .execute(&Command {
                        scope: identity.scope,
                        request_id: [20; 32],
                        expected_generation: identity.generation,
                        action: Action::DeclareBackend {
                            path,
                            backend: BackendReference {
                                opaque_id: [21; 32],
                                version: 1,
                                genesis: [22; 32],
                                configuration: [23; 32],
                                profile: [24; 32],
                            },
                        },
                    })
                    .unwrap();
            }
            1 => {
                catalog
                    .execute(&Command {
                        scope: identity.scope,
                        request_id: [20; 32],
                        expected_generation: identity.generation,
                        action: Action::Allocate {
                            version: DerivationVersion::DevV1,
                            namespace: [4; 32],
                            label: "new uncovered root account".into(),
                        },
                    })
                    .unwrap();
            }
            _ => {
                catalog
                    .execute_import(&ImportCommand {
                        scope: identity.scope,
                        request_id: [20; 32],
                        expected_generation: identity.generation,
                        metadata: ImportMetadata {
                            identity: ImportedIdentity {
                                owner: [21; 32],
                                network: [22; 32],
                                configuration: [23; 32],
                                profile: [24; 32],
                                genesis: [25; 32],
                            },
                            origin: ImportedOrigin::Viewing,
                            authority_digest: [26; 32],
                            scope_digest: [27; 32],
                            material_id: [28; 32],
                            coverage_digest: [29; 32],
                        },
                        approval_digest: [30; 32],
                    })
                    .unwrap();
            }
        }
        drop(catalog);
        drop(custody);
        let (checker, helpers) = unused_helpers(&root.0);
        let files_before = fs::read_dir(&destination).unwrap().count();
        let refused = wallet
            .backup_host_turn_with(
                &session,
                &mut policy,
                &mut copies,
                Some(current()),
                &checker,
                &helpers,
                |_, _| panic!("unapproved source scope reached factor acquisition"),
            )
            .unwrap();
        assert_eq!(
            refused.latest,
            BackupTurnState::NeedsReview,
            "substitution {substitution}"
        );
        assert_eq!(refused.selected_copy, approved.selected_copy);
        assert_eq!(refused.revision, approved.revision);
        assert!(refused.pending_original.is_none());
        assert_eq!(fs::read_dir(&destination).unwrap().count(), files_before);
        assert!(
            wallet
                .copy_list(&session, &copies)
                .unwrap()
                .copies
                .is_empty()
        );
        wallet.close().unwrap();
    }
}

#[test]
fn native_policy_preview_refuses_old_base_catalog_even_when_personal_cut_matches() {
    use crate::wallet_recovery_package::{
        CurrentInventoryExpectation, CurrentInventorySummary, ImportedExpectation, IntendedCapture,
        RecoveryPreview,
    };
    let (root, mut wallet, session, copies, mut policy) = setup();
    // Policy initialization advanced native custody after setup's first copy
    // handle was issued. Reacquire under CURRENT before mutating that store;
    // stale configuration closures must continue to refuse effects.
    drop(copies);
    let mut copies = wallet.open_copy_records(&session, current()).unwrap();
    let destination = root.0.join("approved-backups");
    crate::secret_store::create_private_dir(&destination).unwrap();
    // Current v3 expectations require an included origin; root-only schema-3
    // fixtures are correctly refused. This is authenticated Catalog metadata,
    // with deliberately unavailable material and no genuine package claim.
    let custody = ProtectedSetup::open(&root.0.join("custody"), [1; 32], current()).unwrap();
    let mut catalog = custody.continuity_catalog().unwrap();
    let identity = catalog.identity().unwrap();
    let imported = catalog
        .execute_import(&ImportCommand {
            scope: identity.scope,
            request_id: [35; 32],
            expected_generation: identity.generation,
            metadata: ImportMetadata {
                identity: ImportedIdentity {
                    owner: [21; 32],
                    network: [22; 32],
                    configuration: [23; 32],
                    profile: [24; 32],
                    genesis: [25; 32],
                },
                origin: ImportedOrigin::Viewing,
                authority_digest: [26; 32],
                scope_digest: [27; 32],
                material_id: [28; 32],
                coverage_digest: [29; 32],
            },
            approval_digest: [30; 32],
        })
        .unwrap();
    drop(catalog);
    drop(custody);
    let imports = vec![ImportedExpectation {
        receipt: imported,
        minimum_required_until: 1,
    }];
    let cut = policy.source.current().unwrap();
    let plan =
        PortablePlan::new([41; 32], vec![MethodDescriptor::password([7; 16]).unwrap()]).unwrap();
    let expected = SavedCopyExpectation {
        intended: IntendedCapture {
            catalog: cut.catalog.clone(),
            accounts: vec![],
            current: Some(CurrentInventoryExpectation {
                root_binding: [48; 32],
                imports: imports.clone(),
            }),
            personal: Some(cut.personal.clone()),
        },
        preview: RecoveryPreview {
            content_digest: [42; 32],
            recipient_commitment: plan.context_commitment(),
            catalog: cut.catalog.clone(),
            accounts: vec![],
            known_uncovered: vec![],
            current: Some(CurrentInventorySummary {
                root_binding: [48; 32],
                imports,
                known_uncovered_imports: vec![],
            }),
            personal: Some(cut.personal.clone()),
        },
        plan,
    };
    let missing_base = destination.join("deliberately-unavailable-component-base.cecrp");
    let expectations = expected.encode().unwrap();
    SavedCopyExpectation::decode(&expectations).unwrap();
    crate::native_session::validate_copy_capture(&expectations, [41; 32], cut.catalog.scope, None)
        .unwrap();
    let capture = CopyCapture::new([41; 32], 3, expectations.to_vec()).unwrap();
    wallet
        .mutate_copies(
            &session,
            &mut copies,
            [43; 32],
            CopyChange::Prepare {
                capture,
                copy_id: [44; 32],
                path: missing_base,
                label: "synthetic component base".into(),
            },
        )
        .unwrap();
    // Only the cached component receipt is synthetic. The normal preview still
    // must compare its authenticated Catalog cut before attempting base I/O.
    let mut fixture = serde_json::to_value(&copies.snapshot).unwrap();
    fixture["copies"][0]["ciphertext"] = serde_json::json!([vec![90u8; 32], 1]);
    fixture["copies"][0]["last_success"] = serde_json::json!({"operation":vec![91u8;32],"verified_at_unix_ms":12345,"method":"Password","slot":vec![7u8;16],"digest":vec![90u8;32],"len":1});
    copies.snapshot = serde_json::from_value(fixture).unwrap();
    let (checker, helpers) = unused_helpers(&root.0);
    let matching = wallet.preview_backup_policy(
        &session,
        &mut policy,
        &copies,
        [45; 32],
        [46; 32],
        [44; 32],
        &destination,
        b"component password",
        &checker,
        &helpers,
    );
    assert!(
        matches!(matching, Err(WalletError::Permissions)),
        "matching component cut must reach missing base I/O"
    );
    let custody = ProtectedSetup::open(&root.0.join("custody"), [1; 32], current()).unwrap();
    let mut catalog = custody.continuity_catalog().unwrap();
    let identity = catalog.identity().unwrap();
    let path = catalog.accounts().unwrap()[0].path;
    catalog
        .execute(&Command {
            scope: identity.scope,
            request_id: [47; 32],
            expected_generation: identity.generation,
            action: Action::Rename {
                path,
                label: "changed Catalog, unchanged personal cut".into(),
            },
        })
        .unwrap();
    drop(catalog);
    drop(custody);
    let changed = wallet.preview_backup_policy(
        &session,
        &mut policy,
        &copies,
        [45; 32],
        [46; 32],
        [44; 32],
        &destination,
        b"component password",
        &checker,
        &helpers,
    );
    assert!(matches!(changed, Err(WalletError::RecoveryGuarded)));
    assert!(
        !wallet
            .backup_policy_view(&session, &policy)
            .unwrap()
            .enabled
    );
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);
    wallet.close().unwrap();
}

#[test]
fn native_policy_turn_refuses_stale_current_after_custody_method_change() {
    let (root, wallet, session, mut copies, mut policy) = setup();
    let destination = root.0.join("approved-backups");
    enroll_component_policy(&wallet, &session, &mut policy, &destination);
    let mut custody = ProtectedSetup::open(&root.0.join("custody"), [1; 32], current()).unwrap();
    let generation = custody.generation();
    custody
        .change_method(
            [50; 32],
            generation,
            current(),
            crate::protected_setup::MethodChange::AddPassword {
                slot: [51; 16],
                password: b"changed current custody configuration",
            },
        )
        .unwrap();
    drop(custody);
    let (checker, helpers) = unused_helpers(&root.0);
    assert!(
        wallet
            .backup_host_turn_with(
                &session,
                &mut policy,
                &mut copies,
                Some(current()),
                &checker,
                &helpers,
                |_, _| panic!("stale CURRENT reached factor acquisition")
            )
            .is_err()
    );
    assert_eq!(fs::read_dir(&destination).unwrap().count(), 0);
    wallet.close().unwrap();
}
