//! Selected-role acquisition checks. Export-only expectations are DATA scope
//! fixtures, never evidence of a validated spending import or financial readiness.
use super::*;
use crate::native_session::{KnownAccessRole, KnownAccessStage};
use cec_wallet_catalog::ImportedIdentity;
use std::os::unix::fs::DirBuilderExt;
#[path = "../tests/support/saved_copy_fixture.rs"]
mod saved_copy_fixture;

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        let path = PathBuf::from("/dev/shm").join(format!(
            "cec-s07-selected-{}-{}",
            std::process::id(),
            hex::encode(random().unwrap())
        ));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
fn credential() -> Credential<'static> {
    Credential::Password {
        slot: [7; 16],
        password: b"S07 selected disposable",
    }
}
fn wallet(root: &Path, id: u8) -> (ProtectedSetup, NativeWallet, Session) {
    let dir = root.join(format!("custody-{id}"));
    let mut setup = ProtectedSetup::create(
        &dir,
        [id; 32],
        crate::protected_setup::Protection::Password {
            slot: [7; 16],
            password: b"S07 selected disposable",
        },
        random().unwrap(),
        random().unwrap(),
        "equal nickname",
    )
    .unwrap();
    setup.allocate_initial_catalog(credential()).unwrap();
    drop(setup);
    let (wallet, session) = NativeWallet::begin_open(&dir, [id; 32])
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let setup = ProtectedSetup::open(&dir, [id; 32], credential()).unwrap();
    (setup, wallet, session)
}
fn checker(root: &Path) -> OfflineChecker {
    OfflineChecker {
        worker: crate::pndr_recovery_kit::ArchiveWorkerPin {
            path: root.join("unused"),
            sha256: [0; 32],
        },
        workspace: root.to_owned(),
    }
}
fn binding(
    request: &PairingRequest,
    source: Id,
) -> crate::selected_spending::SpendingTransferBinding {
    crate::selected_spending::SpendingTransferBinding {
        request_id: request.request_id,
        source,
        source_generation: 1,
        recipient: crate::selected_spending::recipient_digest(&request.recipient),
        destination: request.destination_token,
    }
}
fn admit_export(
    wallet: &NativeWallet,
    setup: &ProtectedSetup,
    request: PairingRequest,
    expectation: SelectedExchangeExpectation,
    output: &Path,
) {
    let (capture, generation) = expectation.source();
    wallet
        .exchange_records(setup)
        .unwrap()
        .admit_export(&ExportRecord {
            request,
            destination: BoundPath::capture(output).unwrap(),
            capture,
            generation,
            expectations: Zeroizing::new(expectation.encode().unwrap()),
        })
        .unwrap();
}
#[test]
fn selected_spending_protected_admission_is_scoped_not_acceptance() {
    let root = Scratch::new();
    let (setup, wallet, session) = wallet(&root.0, 61);
    let request = PairingRequest::new(
        ExchangeKind::SelectedSpending,
        &x25519::Identity::generate(),
        unix_now().unwrap(),
    )
    .unwrap();
    let expected =
        SelectedExchangeExpectation::Spending(crate::selected_spending::SpendingTransferApproval {
            binding: binding(&request, [81; 32]),
            expected: crate::selected_spending::SelectedSpendingExpected {
                identity: ImportedIdentity {
                    owner: [11; 32],
                    network: [12; 32],
                    configuration: [13; 32],
                    profile: [14; 32],
                    genesis: [15; 32],
                },
                authority_digest: [16; 32],
                minimum_required_until: 112,
            },
        });
    let id = request.request_id;
    admit_export(
        &wallet,
        &setup,
        request,
        expected,
        &root.0.join("private-output"),
    );
    drop(setup);
    let checker = checker(&root.0);
    let observation = wallet
        .acquire_known_access(
            &session,
            credential(),
            ExchangeCheckers {
                checker: &checker,
                helpers: None,
            },
            None,
        )
        .unwrap();
    let view = wallet.known_access_view(&observation).unwrap();
    assert_eq!(view.rows.len(), 1);
    assert_eq!(view.rows[0].role, KnownAccessRole::AccountSpender);
    assert_eq!(view.rows[0].stage, KnownAccessStage::ExportAdmitted);
    assert_eq!(
        view.rows[0].accounts[0].origin,
        super::KnownAccessOrigin::Derived
    );
    // Filenames and equal labels cannot authenticate another original.
    let path = wallet
        .directory
        .join(format!(".exchange-{}-export", hex::encode(id)));
    let foreign = wallet
        .directory
        .join(format!(".exchange-{}-export", hex::encode([98; 32])));
    std::fs::copy(&path, &foreign).unwrap();
    let incomplete = wallet
        .acquire_known_access(
            &session,
            credential(),
            ExchangeCheckers {
                checker: &checker,
                helpers: None,
            },
            Some(&observation),
        )
        .unwrap();
    assert_eq!(wallet.known_access_view(&incomplete).unwrap().rows.len(), 1);
    assert!(
        !wallet
            .known_access_view(&incomplete)
            .unwrap()
            .local_records_complete
    );
    assert!(
        wallet
            .known_access_view(&incomplete)
            .unwrap()
            .refresh_failed
    );
    std::fs::remove_file(foreign).unwrap();
    // Authenticated original damage retains its original cut, not an empty list.
    let original = std::fs::read(&path).unwrap();
    let mut corrupt = original.clone();
    corrupt[0] ^= 1;
    std::fs::write(&path, &corrupt).unwrap();
    let damaged = wallet
        .acquire_known_access(
            &session,
            credential(),
            ExchangeCheckers {
                checker: &checker,
                helpers: None,
            },
            Some(&observation),
        )
        .unwrap();
    let damaged_view = wallet.known_access_view(&damaged).unwrap();
    assert_eq!(damaged_view.rows.len(), 1);
    assert!(!damaged_view.rows[0].originals_available);
    assert_eq!(damaged_view.rows[0].observed, view.rows[0].observed);
    std::fs::write(&path, original).unwrap();
    // Directory work itself is capped even when unrelated entries dominate.
    for i in 0..super::KNOWN_ACCESS_SCAN_LIMIT + 1 {
        std::fs::write(wallet.directory.join(format!("unrelated-{i}")), b"x").unwrap();
    }
    let limited = wallet
        .acquire_known_access(
            &session,
            credential(),
            ExchangeCheckers {
                checker: &checker,
                helpers: None,
            },
            Some(&observation),
        )
        .unwrap();
    let limited_view = wallet.known_access_view(&limited).unwrap();
    assert!(limited_view.limit_reached);
    assert!(!limited_view.local_records_complete);
    assert_eq!(limited_view.rows.len(), 1);
}

#[test]
#[ignore = "explicit pinned real viewing helpers and corrected ND1"]
fn genuine_selected_viewing_import_projects_only_selected_scope() {
    use cec_disclosure::{account_view as view, bounded_worker::PinnedSealWorker};
    let root = Scratch::new();
    let (crypto, crypto_hash) = saved_copy_fixture::helper(
        &root.0,
        "CEC_S01_VIEW_CRYPTO",
        "crypto",
        "c492572631d69ce42e6043b355701d0aa6ffdf87b94d258619dd343729a5c656",
    );
    let (scopes, scopes_hash) = saved_copy_fixture::helper(
        &root.0,
        "CEC_S01_VIEW_SCOPES",
        "scopes",
        "f0624c4d727b1e99c746a1fbf4247876408b423b607bdcc17a242dd3ad8d7c06",
    );
    let (nd1, nd1_hash) = saved_copy_fixture::helper(
        &root.0,
        "CEC_S01_ND1_FIXTURE",
        "nd1",
        "be88fe429884c62b034a5137648372b05187e331650493d880d2e348503b61b3",
    );
    let helpers = PinnedHelpers::pin(&crypto, crypto_hash, &scopes, scopes_hash).unwrap();
    let worker = PinnedSealWorker::pin(&nd1, nd1_hash)
        .unwrap_or_else(|_| panic!("S07 selected ND1 pin refused"));
    let (setup, receiver, session) = wallet(&root.0, 62);
    let root_before = setup.exchange_import_scope().unwrap();
    drop(setup);
    let request = receiver
        .create_exchange_request(&session, ExchangeKind::SelectedViewing, credential())
        .unwrap();
    let content = saved_copy_fixture::content(&worker);
    let preview = view::preview(&content, &request.recipient).unwrap();
    let expectation = SelectedExchangeExpectation::Viewing {
        binding: binding(&request, [82; 32]),
        preview,
    };
    let raw = expectation.encode().unwrap();
    let inner = view::protect(
        &content,
        &request.recipient,
        &match expectation.preview() {
            SelectedExchangePreview::Viewing(p) => p,
            _ => unreachable!(),
        },
        &helpers,
    )
    .unwrap();
    let saved = seal_carrier(&request, [82; 32], 1, &raw, inner.ciphertext(), None).unwrap();
    let confirmation = PairingConfirmation::for_saved(&request, [82; 32], 1, &raw, &saved).unwrap();
    let file = root.0.join("view-carrier");
    files::publish_new(&file, &saved).unwrap();
    let action = receiver
        .preview_exchange_import(&session, &confirmation.to_qr(), &file)
        .unwrap();
    let checker = checker(&root.0);
    let result = receiver
        .confirm_exchange_import(
            &action,
            credential(),
            ExchangeCheckers {
                checker: &checker,
                helpers: Some(&helpers),
            },
        )
        .unwrap();
    assert_eq!(result.receipt.kind, ExchangeKind::SelectedViewing);
    // Import can advance CURRENT; reacquire under its actual new generation.
    let (receiver, session) = NativeWallet::begin_open(&receiver.directory, [62; 32])
        .unwrap()
        .open_methods(credential())
        .unwrap();
    let observation = receiver
        .acquire_known_access(
            &session,
            credential(),
            ExchangeCheckers {
                checker: &checker,
                helpers: Some(&helpers),
            },
            None,
        )
        .unwrap();
    let overview = receiver.known_access_view(&observation).unwrap();
    assert_eq!(overview.rows.len(), 1);
    assert_eq!(overview.rows[0].role, KnownAccessRole::AccountViewer);
    assert_eq!(
        overview.rows[0].accounts[0].origin,
        super::KnownAccessOrigin::ImportedViewing
    );
    assert_eq!(
        overview.rows[0].stage,
        KnownAccessStage::LocalInactiveAcceptance
    );
    let reopened = ProtectedSetup::open(&receiver.directory, [62; 32], credential()).unwrap();
    let after = reopened.exchange_import_scope().unwrap();
    assert_eq!(after.wallet_id, root_before.wallet_id);
    assert_eq!(after.root_ref, root_before.root_ref);
    let safe = serde_json::to_string(overview).unwrap();
    assert!(!safe.contains("equal nickname"));
    assert!(!safe.contains("CEC-S07:"));
    assert!(!safe.contains(root.0.to_str().unwrap()));
    assert!(!safe.contains("PNDRNAM"));
}

#[test]
fn selected_protected_cross_source_and_wrong_role_are_incomplete() {
    let root = Scratch::new();
    let (setup, wallet, session) = wallet(&root.0, 63);
    let checker = checker(&root.0);
    for wrong_role in [false, true] {
        let mut request = PairingRequest::new(
            ExchangeKind::SelectedSpending,
            &x25519::Identity::generate(),
            unix_now().unwrap(),
        )
        .unwrap();
        let expected = SelectedExchangeExpectation::Spending(
            crate::selected_spending::SpendingTransferApproval {
                binding: binding(&request, [83; 32]),
                expected: crate::selected_spending::SelectedSpendingExpected {
                    identity: ImportedIdentity {
                        owner: [21; 32],
                        network: [22; 32],
                        configuration: [23; 32],
                        profile: [24; 32],
                        genesis: [25; 32],
                    },
                    authority_digest: [26; 32],
                    minimum_required_until: 112,
                },
            },
        );
        if wrong_role {
            request.kind = ExchangeKind::SelectedViewing;
        }
        wallet
            .exchange_records(&setup)
            .unwrap()
            .admit_export(&ExportRecord {
                request,
                destination: BoundPath::capture(&root.0.join("output")).unwrap(),
                capture: if wrong_role { [83; 32] } else { [84; 32] },
                generation: 1,
                expectations: Zeroizing::new(expected.encode().unwrap()),
            })
            .unwrap();
    }
    drop(setup);
    let observation = wallet
        .acquire_known_access(
            &session,
            credential(),
            ExchangeCheckers {
                checker: &checker,
                helpers: None,
            },
            None,
        )
        .unwrap();
    let view = wallet.known_access_view(&observation).unwrap();
    assert!(view.rows.is_empty());
    assert!(!view.local_records_complete);
    assert!(view.refresh_failed);
}
