//! S10 ordinary-library consumer: genuine saved current FullWallet and exact
//! paired selected import remain inactive; destination-only cold staging.
#![cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
use cec_wallet::{
    native_restore_staging::RestoreExpectations,
    native_session::{ExchangeCheckers, ExchangePayload, ExchangeSource, NativeWallet},
    native_setup::{BackupAdvice, NativeSetup, ProtectionChoice, SetupIntent},
    paired_exchange::ExchangeKind,
    pndr_owner_setup::CreateWallet,
    pndr_recovery_kit::{ArchiveWorkerPin, TransportMode},
    protected_setup::{Credential, ProtectedSetup, Protection},
    wallet_accounts::AccountContext,
    wallet_recovery_package::{
        OfflineChecker,
        portable::{MethodMaterial, random_package_id},
    },
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Command, Stdio},
};
const SLOT: [u8; 16] = [0xa0; 16];
type Id = [u8; 32];
fn random() -> Id {
    random_package_id().unwrap()
}
#[derive(Deserialize)]
struct Fixture {
    source: PathBuf,
    id: Id,
    slot: [u8; 16],
    command_id: [u8; 16],
    minimum_required_until: u64,
    identity: cec_wallet_catalog::ImportedIdentity,
}
#[derive(Clone, Deserialize, Serialize)]
struct Role {
    path: PathBuf,
    sha256_hex: String,
}
fn root() -> PathBuf {
    PathBuf::from(std::env::var_os("CEC_S10_FIXTURE").unwrap())
}
fn credential(password: &[u8]) -> Credential<'_> {
    Credential::Password {
        slot: SLOT,
        password,
    }
}
fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap()
}
fn save(path: &Path, value: &impl Serialize) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(&serde_json::to_vec(value).unwrap()).unwrap();
    f.sync_all().unwrap()
}
fn files(root: &Path) -> BTreeMap<PathBuf, Id> {
    fn visit(root: &Path, path: &Path, out: &mut BTreeMap<PathBuf, Id>) {
        for row in fs::read_dir(path).unwrap() {
            let row = row.unwrap();
            if row.file_type().unwrap().is_dir() {
                visit(root, &row.path(), out)
            } else {
                assert!(row.file_type().unwrap().is_file());
                out.insert(
                    row.path().strip_prefix(root).unwrap().to_owned(),
                    Sha256::digest(fs::read(row.path()).unwrap()).into(),
                );
            }
        }
    }
    let mut out = BTreeMap::new();
    visit(root, root, &mut out);
    out
}
fn roles() -> BTreeMap<String, Role> {
    serde_json::from_slice::<serde_json::Value>(&fs::read("/inputs/roles.json").unwrap()).unwrap()["roles"].as_object().unwrap().iter().map(|(name,value)|(name.clone(),serde_json::from_value(value.clone()).unwrap())).collect()
}
fn checker(root: &Path, roles: &BTreeMap<String, Role>) -> OfflineChecker {
    let r = &roles["archive"];
    OfflineChecker {
        worker: ArchiveWorkerPin {
            path: r.path.clone(),
            sha256: hex::decode(&r.sha256_hex).unwrap().try_into().unwrap(),
        },
        workspace: root.to_owned(),
    }
}
fn helpers(roles: &BTreeMap<String, Role>) -> cec_disclosure::account_view::PinnedHelpers {
    let a = &roles["view_crypto"];
    let b = &roles["view_scopes"];
    cec_disclosure::account_view::PinnedHelpers::pin(
        &a.path,
        hex::decode(&a.sha256_hex).unwrap().try_into().unwrap(),
        &b.path,
        hex::decode(&b.sha256_hex).unwrap().try_into().unwrap(),
    )
    .unwrap()
}
#[test]
#[ignore = "fresh S10 launcher only; no financial actor or source-included APIs"]
fn genuine_resumable_setup_restore_add() {
    let root = root();
    let f: Fixture = serde_json::from_slice(&fs::read(root.join("meta.json")).unwrap()).unwrap();
    let roles = roles();
    let checker = checker(&root.join("check"), &roles);
    let helpers = helpers(&roles);
    assert!(
        !root.join("p/c.sock").exists()
            || std::os::unix::net::UnixStream::connect(root.join("p/c.sock")).is_err()
    );
    let password = zeroize::Zeroizing::new(fs::read("/inputs/source").unwrap());
    let source_current = || Credential::Password {
        slot: f.slot,
        password: &password,
    };
    let mut source_setup = NativeSetup::open(&root.join("setup")).unwrap();
    let mut original_custody = ProtectedSetup::open(&f.source, f.id, source_current()).unwrap();
    source_setup
        .acquire_custody(&mut original_custody, source_current())
        .unwrap();
    drop(original_custody);
    let (mut source, session) = NativeWallet::begin_open(&f.source, f.id)
        .unwrap()
        .open_methods(source_current())
        .unwrap();
    let mut copies = source
        .open_copy_records(&session, source_current())
        .unwrap();
    source_setup
        .refresh_copies(&source, &session, &mut copies)
        .unwrap();
    assert_eq!(
        source_setup.progress().unwrap().backup,
        BackupAdvice::Postponed
    );
    assert!(source.copy_list(&session, &copies).unwrap().postponed);
    assert!(
        source
            .copy_list(&session, &copies)
            .unwrap()
            .copies
            .is_empty()
    );
    drop(copies);
    drop(source_setup);
    let source_before = files(&f.source);
    let context = AccountContext {
        network: f.identity.network,
        configuration: f.identity.configuration,
        profile: f.identity.profile,
        genesis: f.identity.genesis,
    };
    // A fully formed but different original context must refuse the real
    // saved capture before any destination custody or import can be selected.
    let bad_home = root.join("bad-restore-home");
    mkdir(&bad_home);
    let mut wrong = context;
    wrong.genesis[0] ^= 1;
    let wrong_intent = SetupIntent::restore(
        random(),
        random(),
        random(),
        &bad_home.join("custody"),
        wrong,
        ProtectionChoice::Password { slot: SLOT },
    )
    .unwrap();
    let wrong_setup = NativeSetup::begin(&bad_home.join("setup"), wrong_intent).unwrap();
    let wrong_expectations =
        RestoreExpectations::decode(&fs::read(root.join("expectations")).unwrap()).unwrap();
    assert!(
        wrong_setup
            .restore_saved(
                &root.join("full-wallet.cec"),
                wrong_expectations,
                MethodMaterial::Password {
                    slot: SLOT,
                    password: zeroize::Zeroizing::new(fs::read("/inputs/package").unwrap())
                },
                &checker,
                &helpers,
                SLOT,
                b"r"
            )
            .is_err()
    );
    assert!(!bad_home.join("custody").exists());
    let home = root.join("restore-home");
    mkdir(&home);
    let expectations =
        RestoreExpectations::decode(&fs::read(root.join("expectations")).unwrap()).unwrap();
    let restore_intent = SetupIntent::restore(
        random(),
        random(),
        random(),
        &home.join("custody"),
        context,
        ProtectionChoice::Password { slot: SLOT },
    )
    .unwrap();
    let restore = NativeSetup::begin(&home.join("setup"), restore_intent).unwrap();
    let staged = restore
        .restore_saved(
            &root.join("full-wallet.cec"),
            expectations,
            MethodMaterial::Password {
                slot: SLOT,
                password: zeroize::Zeroizing::new(fs::read("/inputs/package").unwrap()),
            },
            &checker,
            &helpers,
            SLOT,
            b"r",
        )
        .unwrap();
    let progress = staged.staged().progress().unwrap();
    assert!(progress.activation_pending && !progress.current_catalog_established);
    assert!(progress.captured_metadata_readable);
    assert_eq!(progress.rows.len(), 1);
    assert!(!progress.rows[0].financially_usable);
    let personal = staged.staged().personal_records().unwrap();
    assert_eq!(personal.summary.version, 2);
    assert!(personal.records.iter().any(|r|matches!(&r.value,Some(cec_wallet::native_session::PersonalValueView::Note{text,..}) if text=="S10 preserved private note")));
    save(&home.join("expected-progress"), &progress);
    save(&home.join("public-roles"), &roles);
    drop(staged);
    // Same selected custody is reacquired without package material or source.
    let restore = NativeSetup::open(&home.join("setup")).unwrap();
    let staged = restore
        .open_restore(SLOT, b"r", &checker, &helpers)
        .unwrap();
    assert_eq!(staged.staged().progress().unwrap(), progress);
    drop(staged);
    assert_eq!(files(&f.source), source_before);
    // The receiver has its own root and committed allocation before Add.
    let rh = root.join("receiver-home");
    mkdir(&rh);
    let destination = rh.join("custody");
    let receiver_id = random();
    let mut custody = ProtectedSetup::create(
        &destination,
        receiver_id,
        Protection::Password {
            slot: SLOT,
            password: b"a",
        },
        random(),
        random(),
        "S10 independent receiver",
    )
    .unwrap();
    let allocation = custody.allocate_initial_catalog(credential(b"a")).unwrap();
    drop(custody);
    let add_intent = SetupIntent::add(
        random(),
        receiver_id,
        &destination,
        context,
        ExchangeKind::SelectedSpending,
        ProtectionChoice::Password { slot: SLOT },
    )
    .unwrap();
    let mut add = NativeSetup::begin(&rh.join("setup"), add_intent).unwrap();
    let mut custody = ProtectedSetup::open(&destination, receiver_id, credential(b"a")).unwrap();
    add.acquire_custody(&mut custody, credential(b"a")).unwrap();
    drop(custody);
    let (receiver, rs) = NativeWallet::begin_open(&destination, receiver_id)
        .unwrap()
        .open_methods(credential(b"a"))
        .unwrap();
    let before = receiver
        .observe_recovery(&rs, credential(b"a"), None)
        .unwrap();
    let before = receiver.recovery_inventory(&rs, &before).unwrap();
    let request = add.add_request(&receiver, &rs, credential(b"a")).unwrap();
    let same_request = add.add_request(&receiver, &rs, credential(b"a")).unwrap();
    assert_eq!(same_request.request_id(), request.request_id());
    assert_eq!(same_request.to_qr(), request.to_qr());
    let original = CreateWallet {
        command_id: f.command_id,
        directory: f.source.join("account"),
        transport: TransportMode::Off,
    };
    let args = || ExchangeSource::Spending {
        request: &original,
        minimum_required_until: f.minimum_required_until,
        checker: &checker,
    };
    let carrier = root.join("paired-selected.cec");
    let action = source
        .preview_exchange_export(
            &session,
            &request.to_qr(),
            &carrier,
            args(),
            source_current(),
        )
        .unwrap();
    let confirmation = source
        .confirm_exchange_export(&action, args(), source_current())
        .unwrap();
    let incoming = add
        .add_preview(&receiver, &rs, &confirmation.to_qr(), &carrier)
        .unwrap();
    let result = add
        .add_confirm(
            &receiver,
            &incoming,
            credential(b"a"),
            ExchangeCheckers {
                checker: &checker,
                helpers: Some(&helpers),
            },
        )
        .unwrap();
    let native_receipt = result.receipt().clone();
    assert_eq!(native_receipt.kind, ExchangeKind::SelectedSpending);
    drop(result);
    receiver.close().unwrap();
    drop(add);
    let (receiver, rs) = NativeWallet::begin_open(&destination, receiver_id)
        .unwrap()
        .open_methods(credential(b"a"))
        .unwrap();
    let mut add = NativeSetup::open(&rh.join("setup")).unwrap();
    let mut custody = ProtectedSetup::open(&destination, receiver_id, credential(b"a")).unwrap();
    add.acquire_custody(&mut custody, credential(b"a")).unwrap();
    assert!(custody.allocate_initial_catalog(credential(b"a")).unwrap() == allocation);
    drop(custody);
    let action = add
        .add_reconcile(&receiver, &rs, &carrier, credential(b"a"))
        .unwrap();
    let result = add
        .add_confirm(
            &receiver,
            &action,
            credential(b"a"),
            ExchangeCheckers {
                checker: &checker,
                helpers: Some(&helpers),
            },
        )
        .unwrap();
    assert_eq!(result.receipt(), &native_receipt);
    let imported = match receiver.exchange_result_payload(&result).unwrap() {
        ExchangePayload::Spending(s) => s,
        _ => panic!("Add changed selected fixed role"),
    };
    assert_eq!(imported.status(), "INACTIVE_IMPORT");
    assert!(imported.receipt().command.metadata.identity == f.identity);
    assert!(imported.receipt().command.scope == allocation.command.scope);
    drop(result);
    let after = receiver
        .observe_recovery(&rs, credential(b"a"), None)
        .unwrap();
    let after = receiver.recovery_inventory(&rs, &after).unwrap();
    assert_eq!(after.rows.len(), before.rows.len() + 1);
    assert_eq!(&after.rows[..before.rows.len()], before.rows.as_slice());
    assert_eq!(
        after.catalog_generation,
        Some(before.catalog_generation.unwrap() + 1)
    );
    receiver.close().unwrap();
    drop(add);
    source.close().unwrap();
    drop(password);
    // No parent custody lease reaches cold. Mount only the destination and
    // immutable public executable/dependencies; close inherited descriptors.
    let before = files(&home);
    cold(&root, &home, &roles);
    assert_eq!(files(&home), before);
    save(
        &root.join("outcome.json"),
        &serde_json::json!({"result":"PASS","restore":"CURRENT_FULLWALLET_V3_PERSONAL_V2_INACTIVE","add":"PAIRED_SELECTED_SPENDING_INACTIVE","cold":"DESTINATION_ONLY","new_payment_confirm":0,"financial_runtime":0,"funding_transfer":0,"account_restore_fence":0,"writer_handoff":0,"restore_operations":1,"paired_imports":1,"receiver_allocations":1,"postponed_retained":true}),
    );
}
fn cold(root: &Path, home: &Path, roles: &BTreeMap<String, Role>) {
    let executable = std::env::current_exe().unwrap();
    let mut libraries = BTreeSet::new();
    let mut programs = vec![
        executable.clone(),
        PathBuf::from("/usr/bin/bwrap"),
        PathBuf::from("/bin/bash"),
    ];
    for name in ["archive", "view_crypto", "view_scopes"] {
        programs.push(roles[name].path.clone())
    }
    for program in programs {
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
    let mut cmd = Command::new("/usr/bin/bwrap");
    cmd.env_clear().stdin(Stdio::null()).args([
        "--unshare-all",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--clearenv",
        "--tmpfs",
        "/",
        "--proc",
        "/proc",
        "--dev",
        "/dev",
        "--tmpfs",
        "/tmp",
        "--dir",
        "/dev/shm",
        "--tmpfs",
        "/dev/shm",
        "--perms",
        "0700",
        "--dir",
        "/scratch",
        "--perms",
        "0700",
        "--dir",
        "/runtime",
    ]);
    let mut parents = BTreeSet::new();
    for path in [
        home.to_owned(),
        roles["archive"].path.clone(),
        roles["view_crypto"].path.clone(),
        roles["view_scopes"].path.clone(),
    ] {
        for parent in path.ancestors().skip(1) {
            if parent != Path::new("/") {
                parents.insert(parent.to_owned());
            }
        }
    }
    let mut parents = parents.into_iter().collect::<Vec<_>>();
    parents.sort_by_key(|p| p.components().count());
    for p in parents {
        cmd.args(["--perms", "0700", "--dir"]).arg(p);
    }
    for library in libraries {
        cmd.arg("--ro-bind")
            .arg(fs::canonicalize(&library).unwrap())
            .arg(library);
    }
    for p in [
        "/usr/bin/bwrap",
        "/bin/bash",
        "/usr/bin/ldd",
        "/dev/null",
        "/dev/urandom",
    ] {
        cmd.arg("--ro-bind")
            .arg(fs::canonicalize(p).unwrap())
            .arg(p);
    }
    for name in ["archive", "view_crypto", "view_scopes"] {
        cmd.arg("--ro-bind")
            .arg(&roles[name].path)
            .arg(&roles[name].path);
    }
    cmd.arg("--ro-bind")
        .arg(executable)
        .arg("/runtime/test")
        .arg("--bind")
        .arg(home)
        .arg(home)
        .args(["--setenv", "CEC_S10_COLD_HOME"])
        .arg(home)
        .args([
            "--remount-ro",
            "/",
            "--chdir",
            "/scratch",
            "--",
            "/runtime/test",
            "destination_only_setup_cold_child",
            "--exact",
            "--ignored",
            "--test-threads=1",
        ]);
    unsafe {
        cmd.pre_exec(|| {
            if libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as i32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = cmd.output().unwrap();
    fs::write(root.join("cold.stdout"), &output.stdout).unwrap();
    fs::write(root.join("cold.stderr"), &output.stderr).unwrap();
    assert!(
        output.status.success(),
        "destination-only setup cold failed; private result retained"
    );
    assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed; 0 failed"));
}
#[test]
#[ignore = "destination-only nested sandbox child"]
fn destination_only_setup_cold_child() {
    let home = PathBuf::from(std::env::var_os("CEC_S10_COLD_HOME").unwrap());
    assert!(!Path::new("/inputs").exists());
    let parent = home.parent().unwrap();
    for leaf in [
        "source",
        "native",
        "p",
        "full-wallet.cec",
        "expectations",
        "receiver-home",
    ] {
        assert!(!parent.join(leaf).exists());
    }
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    let roles: BTreeMap<String, Role> =
        serde_json::from_slice(&fs::read(home.join("public-roles")).unwrap()).unwrap();
    // /scratch is part of the read-only root mount. Checker scratch must
    // remain on the explicitly private writable tmpfs after remount-ro.
    let workspace = Path::new("/tmp/check");
    mkdir(workspace);
    let checker = checker(workspace, &roles);
    let helpers = helpers(&roles);
    let setup = NativeSetup::open(&home.join("setup")).unwrap();
    let staged = setup.open_restore(SLOT, b"r", &checker, &helpers).unwrap();
    let expected: serde_json::Value =
        serde_json::from_slice(&fs::read(home.join("expected-progress")).unwrap()).unwrap();
    assert_eq!(
        serde_json::to_value(staged.staged().progress().unwrap()).unwrap(),
        expected
    );
    assert!(
        !staged
            .staged()
            .progress()
            .unwrap()
            .current_catalog_established
    );
}
