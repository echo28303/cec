//! S07-R1 ordinary-library spending import. The separately compiled unit-only
//! preparer creates genuine original custody; this consumer has no fault feature.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_wallet::{
    native_session::{
        ExchangeCheckers, ExchangePayload, ExchangeSource, KnownAccessDirection, KnownAccessOrigin,
        KnownAccessRole, KnownAccessStage, NativeWallet,
    },
    paired_exchange::ExchangeKind,
    pndr_owner_setup::CreateWallet,
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::{Credential, ProtectedSetup, Protection},
    selected_spending::SelectedSpendingExpected,
    wallet_recovery_package::{OfflineChecker, portable},
};
use cec_wallet_catalog::{ImportReceipt, ImportedIdentity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    os::unix::{fs::PermissionsExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

#[derive(Deserialize)]
struct Fixture {
    source: PathBuf,
    id: [u8; 32],
    slot: [u8; 16],
    command_id: [u8; 16],
    minimum_required_until: u64,
    identity: ImportedIdentity,
    sibling_owner: [u8; 32],
}
#[derive(Serialize, Deserialize)]
struct Expected {
    row: [u8; 32],
    capture: [u8; 32],
    source_generation: u64,
    import: ImportReceipt,
    minimum_required_until: u64,
    catalog_generation: u64,
    archive_sha256: [u8; 32],
    denied: Vec<PathBuf>,
}
fn current() -> Credential<'static> {
    Credential::Password {
        slot: [0x79; 16],
        password: b"S07-R1 independent receiver only",
    }
}
fn files(path: &Path) -> BTreeMap<PathBuf, [u8; 32]> {
    fn visit(root: &Path, path: &Path, result: &mut BTreeMap<PathBuf, [u8; 32]>) {
        for entry in fs::read_dir(path).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_dir() {
                visit(root, &entry.path(), result);
            } else {
                assert!(entry.file_type().unwrap().is_file());
                result.insert(
                    entry.path().strip_prefix(root).unwrap().to_owned(),
                    Sha256::digest(fs::read(entry.path()).unwrap()).into(),
                );
            }
        }
    }
    let mut result = BTreeMap::new();
    visit(path, path, &mut result);
    result
}
fn save(path: &Path, value: &impl Serialize) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(&serde_json::to_vec_pretty(value).unwrap())
        .unwrap();
    file.sync_all().unwrap();
}
fn checker(root: &Path, hash: [u8; 32]) -> OfflineChecker {
    OfflineChecker {
        worker: ArchiveWorkerPin {
            path: root.join("archive"),
            sha256: hash,
        },
        workspace: root.to_owned(),
    }
}
fn scope(
    wallet: &NativeWallet,
    observation: &cec_wallet::native_session::KnownAccessObservation,
    identity: ImportedIdentity,
    request: [u8; 32],
    incoming: bool,
) -> ([u8; 32], [u8; 32], u64) {
    wallet
        .authorize_known_access_publication(observation)
        .unwrap();
    let view = wallet.known_access_view(observation).unwrap();
    assert!(view.local_records_complete && !view.refresh_failed && !view.limit_reached);
    assert_eq!(view.rows.len(), 1);
    assert!(!view.exhaustive_copy_inventory && !view.rollback_or_total_deletion_detectable);
    assert_eq!(
        (
            view.scan_limit,
            view.row_limit,
            view.byte_limit,
            view.scope_limit
        ),
        (512, 32, 256 * 1024 * 1024, 64)
    );
    let row = &view.rows[0];
    assert_eq!(row.role, KnownAccessRole::AccountSpender);
    assert_eq!(
        row.direction,
        if incoming {
            KnownAccessDirection::Incoming
        } else {
            KnownAccessDirection::Outgoing
        }
    );
    assert_eq!(
        row.stage,
        if incoming {
            KnownAccessStage::LocalInactiveAcceptance
        } else {
            KnownAccessStage::LocallyPublished
        }
    );
    assert!(row.originals_available && row.captured_scope_established);
    assert!(
        !row.delivery_established
            && !row.writer_authority_established
            && !row.installation_root_adopted
    );
    assert!(!row.original_root_capability && !row.personal_snapshot_included);
    assert_eq!(row.accounts.len(), 1);
    assert_eq!(row.omitted_accounts, 0);
    let account = &row.accounts[0];
    assert_eq!(
        account.origin,
        if incoming {
            KnownAccessOrigin::ImportedSpending
        } else {
            KnownAccessOrigin::Derived
        }
    );
    assert_eq!(
        [
            account.network,
            account.configuration,
            account.profile,
            account.genesis
        ],
        [
            identity.network,
            identity.configuration,
            identity.profile,
            identity.genesis
        ]
    );
    let detail = wallet
        .known_access_detail(observation, row.reference)
        .unwrap();
    assert_eq!(detail.original_request_id, request);
    assert_eq!(detail.accounts.len(), 1);
    assert_eq!(detail.accounts[0].owner, identity.owner);
    assert_eq!(detail.accounts[0].account, *account);
    // The overview's allowlist never emits keys, native paths, or private notes.
    let safe = serde_json::to_string(&view).unwrap();
    for canary in [
        "S07-R1 private sibling",
        "S07-R1 private annotation",
        "source-password",
        "original-kit",
        "authority_digest",
    ] {
        assert!(!safe.contains(canary));
    }
    (
        row.reference,
        detail.capture.unwrap(),
        detail.source_generation.unwrap(),
    )
}

#[test]
#[ignore = "explicit genuine disposable S07-R1 native preparation and pinned archive checker"]
fn genuine_spending_known_access_and_cold_reopen() {
    let root = PathBuf::from(std::env::var_os("CEC_S07R1_FIXTURE").unwrap());
    assert!(root.is_absolute());
    if std::env::var("CEC_S07R1_RETAINED_COLD").as_deref() == Ok("1") {
        // Continue only the original failed cold dependency. This branch never
        // reads source custody/credentials or admits another exchange/import.
        let destination = root.join("receiver");
        let expected: Expected =
            serde_json::from_slice(&fs::read(root.join("expected-cold.json")).unwrap()).unwrap();
        let before = files(&destination);
        cold(&root, &destination, "cold-continuation");
        assert_eq!(files(&destination), before);
        save(
            &root.join("outcome-cold-continuation.json"),
            &serde_json::json!({
                "result":"PASS", "original_request":hex::encode(expected.import.command.request_id),
                "original_import_receipt":hex::encode(Sha256::digest(serde_json::to_vec(&expected.import).unwrap())),
                "original_capture":hex::encode(expected.capture), "catalog_generation":expected.catalog_generation,
                "new_imports":0,"allocations":0,"reconciliations":0,"financial_effects":0,
                "receiver_only_child":true,"receiver_originals_unchanged":true
            }),
        );
        return;
    }
    let fixture: Fixture =
        serde_json::from_slice(&fs::read(root.join("meta.json")).unwrap()).unwrap();
    assert_ne!(fixture.identity.owner, fixture.sibling_owner);
    let source_password = zeroize::Zeroizing::new(fs::read(root.join("source-password")).unwrap());
    let source_current = || Credential::Password {
        slot: fixture.slot,
        password: source_password.as_slice(),
    };
    let archive = PathBuf::from(std::env::var_os("CEC_S07R1_ARCHIVE").unwrap());
    let hash: [u8; 32] = hex::decode(std::env::var("CEC_S07R1_ARCHIVE_SHA256").unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(fs::read(&archive).unwrap())),
        hash
    );
    fs::copy(archive, root.join("archive")).unwrap();
    fs::set_permissions(root.join("archive"), fs::Permissions::from_mode(0o500)).unwrap();
    let checker = checker(&root, hash);
    // The existing generic selected-import API requires view helpers even
    // when its Spending arm uses only the archive checker. Supply actual pins.
    let helper_pin = |name: &str| {
        let path = PathBuf::from(std::env::var_os(name).unwrap());
        let digest: [u8; 32] = hex::decode(std::env::var(format!("{name}_SHA256")).unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        (path, digest)
    };
    let (crypto, crypto_hash) = helper_pin("CEC_S07R1_VIEW_CRYPTO");
    let (scopes, scopes_hash) = helper_pin("CEC_S07R1_VIEW_SCOPES");
    let helpers = cec_disclosure::account_view::PinnedHelpers::pin(
        &crypto,
        crypto_hash,
        &scopes,
        scopes_hash,
    )
    .unwrap();
    let checks = || ExchangeCheckers {
        checker: &checker,
        helpers: Some(&helpers),
    };
    let destination = root.join("receiver");
    let mut custody = ProtectedSetup::create(
        &destination,
        [0x79; 32],
        Protection::Password {
            slot: [0x79; 16],
            password: b"S07-R1 independent receiver only",
        },
        portable::random_package_id().unwrap(),
        portable::random_package_id().unwrap(),
        "receiver original derived",
    )
    .unwrap();
    let allocation = custody.allocate_initial_catalog(current()).unwrap();
    // Retain the receiver's existing derived account and allocation receipt.
    drop(custody);
    let (receiver, receiver_session) = NativeWallet::begin_open(&destination, [0x79; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let before = receiver
        .observe_recovery(&receiver_session, current(), None)
        .unwrap();
    let before_inventory = receiver
        .recovery_inventory(&receiver_session, &before)
        .unwrap();
    assert_eq!(before_inventory.rows.len(), 1);
    let request = receiver
        .create_exchange_request(&receiver_session, ExchangeKind::SelectedSpending, current())
        .unwrap();
    let (source, session) = NativeWallet::begin_open(&fixture.source, fixture.id)
        .unwrap()
        .open_methods(source_current())
        .unwrap();
    let setup = CreateWallet {
        command_id: fixture.command_id,
        directory: fixture.source.join("account"),
        transport: TransportMode::Off,
    };
    let source_args = || ExchangeSource::Spending {
        request: &setup,
        minimum_required_until: fixture.minimum_required_until,
        checker: &checker,
    };
    let carrier = root.join("selected-spending.cec");
    let action = source
        .preview_exchange_export(
            &session,
            &request.to_qr(),
            &carrier,
            source_args(),
            source_current(),
        )
        .unwrap();
    assert!(
        source
            .approve(&session, action.authorization_preview())
            .is_err()
    );
    assert_eq!(action.peer_request().to_qr(), request.to_qr());
    assert!(!carrier.exists());
    let confirmation = source
        .confirm_exchange_export(&action, source_args(), source_current())
        .unwrap();
    assert!(
        receiver
            .preview_exchange_import(&receiver_session, &request.to_qr(), &carrier)
            .is_err()
    );
    let incoming = receiver
        .preview_exchange_import(&receiver_session, &confirmation.to_qr(), &carrier)
        .unwrap();
    assert!(
        receiver
            .approve(&receiver_session, incoming.authorization_preview())
            .is_err()
    );
    let result = receiver
        .confirm_exchange_import(&incoming, current(), checks())
        .unwrap();
    assert_eq!(result.receipt().request_id, request.request_id());
    assert_eq!(result.receipt().kind, ExchangeKind::SelectedSpending);
    let native_receipt = result.receipt().clone();
    assert!(receiver.exchange_result_payload(&result).is_err());
    drop(result);
    receiver.close().unwrap();
    // Import changes CURRENT. Reauthenticate and reopen ONLY the same completed
    // original; the existing reconciliation path reads its owning material.
    let (receiver, receiver_session) = NativeWallet::begin_open(&destination, [0x79; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let completed_files = files(&destination);
    let action = receiver
        .preview_exchange_reconcile(&receiver_session, request.request_id(), &carrier, current())
        .unwrap();
    let reopened = receiver
        .confirm_exchange_import(&action, current(), checks())
        .unwrap();
    assert_eq!(reopened.receipt(), &native_receipt);
    let imported = match receiver.exchange_result_payload(&reopened).unwrap() {
        ExchangePayload::Spending(value) => value,
        _ => panic!("native selected spending produced wrong authority role"),
    };
    assert_eq!(imported.status(), "INACTIVE_IMPORT");
    let receipt = imported.receipt().clone();
    assert!(receipt.command.metadata.identity == fixture.identity);
    assert_eq!(receipt.command.request_id, request.request_id());
    assert!(receipt.command.scope == allocation.command.scope);
    assert!(receipt.command.metadata.origin == cec_wallet_catalog::ImportedOrigin::Spending);
    assert_eq!(files(&destination), completed_files);
    drop(reopened);
    let after = receiver
        .observe_recovery(&receiver_session, current(), None)
        .unwrap();
    let inventory = receiver
        .recovery_inventory(&receiver_session, &after)
        .unwrap();
    assert_eq!(
        inventory.catalog_generation.unwrap(),
        before_inventory.catalog_generation.unwrap() + 1
    );
    assert_eq!(inventory.rows.len(), before_inventory.rows.len() + 1);
    assert_eq!(
        &inventory.rows[..before_inventory.rows.len()],
        before_inventory.rows.as_slice()
    );
    // The imported command retains the receiver's original root scope. The
    // original derived rows survive, and exactly one Catalog generation was
    // consumed by the intentional Import (which has no derivation path).
    let outgoing = source
        .acquire_known_access(&session, source_current(), checks(), None)
        .unwrap();
    let (_, source_capture, source_generation) = scope(
        &source,
        &outgoing,
        fixture.identity,
        request.request_id(),
        false,
    );
    let observation = receiver
        .acquire_known_access(&receiver_session, current(), checks(), None)
        .unwrap();
    let (row, capture, generation) = scope(
        &receiver,
        &observation,
        fixture.identity,
        request.request_id(),
        true,
    );
    assert_eq!((capture, generation), (source_capture, source_generation));
    let expected = Expected {
        row,
        capture,
        source_generation: generation,
        import: receipt,
        minimum_required_until: fixture.minimum_required_until,
        catalog_generation: inventory.catalog_generation.unwrap(),
        archive_sha256: hash,
        denied: vec![
            fixture.source.clone(),
            root.join("source-password"),
            root.join("meta.json"),
        ],
    };
    save(&root.join("expected-cold.json"), &expected);
    let stable = files(&destination);
    for _ in 0..3 {
        let cached = receiver.known_access_view(&observation).unwrap();
        assert_eq!(cached.rows[0].reference, row);
        receiver.known_access_detail(&observation, row).unwrap();
    }
    assert_eq!(files(&destination), stable);
    // Genuine spending ambiguity: a missing final exchange marker remains
    // pending even though authentic imported material still exists. Acquisition
    // cannot repair it or infer acceptance from the import record alone.
    let result_path = destination.join(format!(
        ".exchange-{}-result",
        hex::encode(request.request_id())
    ));
    let held = root.join("held-exchange-result");
    fs::rename(&result_path, &held).unwrap();
    let negative_files = files(&destination);
    let pending = receiver
        .acquire_known_access(&receiver_session, current(), checks(), None)
        .unwrap();
    receiver
        .authorize_known_access_publication(&pending)
        .unwrap();
    assert_eq!(
        receiver.known_access_view(&pending).unwrap().rows[0].stage,
        KnownAccessStage::ImportPending
    );
    let retained = receiver
        .acquire_known_access(&receiver_session, current(), checks(), Some(&observation))
        .unwrap();
    receiver
        .authorize_known_access_publication(&retained)
        .unwrap();
    let retained = receiver.known_access_view(&retained).unwrap();
    assert!(!retained.local_records_complete && !retained.rows[0].originals_available);
    assert_eq!(
        retained.rows[0].stage,
        KnownAccessStage::LocalInactiveAcceptance
    );
    assert_eq!(retained.rows[0].reference, row);
    assert_eq!(
        retained.rows[0].observed,
        receiver.known_access_view(&observation).unwrap().rows[0].observed
    );
    assert_eq!(files(&destination), negative_files);
    assert!(!result_path.exists());
    fs::rename(&held, &result_path).unwrap();
    assert_eq!(files(&destination), stable);
    receiver.close().unwrap();
    source.close().unwrap();
    drop(source_password);
    cold(&root, &destination, "cold");
    assert_eq!(files(&destination), stable);
    save(
        &root.join("outcome.json"),
        &serde_json::json!({
            "result":"PASS", "ordinary_library":true, "cold_receiver_only":true,
            "request":hex::encode(native_receipt.request_id), "carrier":hex::encode(native_receipt.carrier_digest),
            "result_id":hex::encode(native_receipt.result_id), "exchange_receipt":hex::encode(native_receipt.receipt_id),
            "import_receipt":hex::encode(Sha256::digest(serde_json::to_vec(&expected.import).unwrap())),
            "source_capture":hex::encode(capture), "catalog_before":before_inventory.catalog_generation,
            "catalog_after_import":inventory.catalog_generation, "catalog_after_cold":inventory.catalog_generation,
            "derived_rows_before":before_inventory.rows.len(), "derived_rows_after":before_inventory.rows.len(),
            "intentional_imports":1, "cold_imports":0, "payment_originals":0, "payment_proofs":0,
            "payment_submissions":0, "fees":0, "writer_handoffs":0, "restore_fence":0
        }),
    );
}

fn cold(root: &Path, destination: &Path, label: &str) {
    let exe = std::env::current_exe().unwrap();
    let mut libraries = BTreeSet::new();
    for path in [
        &exe,
        &root.join("archive"),
        Path::new("/usr/bin/bwrap"),
        Path::new("/bin/bash"),
    ] {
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
            "--dir",
            "/dev/shm",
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
    // The owning original checker inventories exact loader libraries with ldd
    // and invokes its own restricted bwrap worker. These public launcher files
    // are dependencies of real archive validation, never source-host access.
    for path in ["/usr/bin/bwrap", "/bin/bash", "/usr/bin/ldd"] {
        command
            .arg("--ro-bind")
            .arg(fs::canonicalize(path).unwrap())
            .arg(path);
    }
    command
        .arg("--ro-bind")
        .arg(root.join("archive"))
        .arg("/runtime/archive")
        .arg("--ro-bind")
        .arg(root.join("expected-cold.json"))
        .arg("/expected-cold.json")
        .arg("--bind")
        .arg(destination)
        .arg(destination)
        .arg("--setenv")
        .arg("CEC_S07R1_RECEIVER")
        .arg(destination)
        .args([
            "--chdir",
            "/scratch",
            "--",
            "/runtime/test",
            "cold_spending_known_access_child",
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
    fs::write(root.join(format!("{label}.stdout")), &output.stdout).unwrap();
    fs::write(root.join(format!("{label}.stderr")), &output.stderr).unwrap();
    assert!(
        output.status.success(),
        "receiver-only cold check failed; private diagnostics retained"
    );
    assert!(
        output
            .stdout
            .windows(b"1 passed; 0 failed".len())
            .any(|v| v == b"1 passed; 0 failed")
    );
}

#[test]
#[ignore = "receiver-only nested namespace invoked by parent"]
fn cold_spending_known_access_child() {
    let root = PathBuf::from(std::env::var_os("CEC_S07R1_RECEIVER").unwrap());
    let expected: Expected =
        serde_json::from_slice(&fs::read("/expected-cold.json").unwrap()).unwrap();
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    for path in &expected.denied {
        assert!(!path.exists());
    }
    assert!(
        fs::read_to_string("/proc/net/dev")
            .unwrap()
            .lines()
            .skip(2)
            .all(|line| line.split(':').next().unwrap_or("").trim() == "lo")
    );
    let before = files(&root);
    let checker = OfflineChecker {
        worker: ArchiveWorkerPin {
            path: PathBuf::from("/runtime/archive"),
            sha256: expected.archive_sha256,
        },
        workspace: PathBuf::from("/scratch"),
    };
    let identity = expected.import.command.metadata.identity;
    let custody = ProtectedSetup::open(&root, [0x79; 32], current()).unwrap();
    let reopened = custody
        .reopen_imported_spending(
            current(),
            &SelectedSpendingExpected {
                identity,
                authority_digest: expected.import.command.metadata.authority_digest,
                minimum_required_until: expected.minimum_required_until,
            },
            &checker,
        )
        .unwrap();
    assert!(reopened.receipt() == &expected.import);
    assert_eq!(reopened.status(), "INACTIVE_IMPORT");
    drop(reopened);
    drop(custody);
    let (wallet, session) = NativeWallet::begin_open(&root, [0x79; 32])
        .unwrap()
        .open_methods(current())
        .unwrap();
    let observation = wallet
        .acquire_known_access(
            &session,
            current(),
            ExchangeCheckers {
                checker: &checker,
                helpers: None,
            },
            None,
        )
        .unwrap();
    assert_eq!(
        scope(
            &wallet,
            &observation,
            identity,
            expected.import.command.request_id,
            true
        ),
        (expected.row, expected.capture, expected.source_generation)
    );
    let recovery = wallet.observe_recovery(&session, current(), None).unwrap();
    assert_eq!(
        wallet
            .recovery_inventory(&session, &recovery)
            .unwrap()
            .catalog_generation,
        Some(expected.catalog_generation)
    );
    for _ in 0..3 {
        wallet.known_access_view(&observation).unwrap();
        wallet
            .known_access_detail(&observation, expected.row)
            .unwrap();
    }
    wallet.close().unwrap();
    assert_eq!(files(&root), before);
}
