//! The B restore and payment process receives its own custody and the selected
//! original account factors. A's custody and native dispatch key are hidden.
use super::*;
use crate::{
    pndr_api::{ActivityItem, FinancialState, Response},
    private_authority_store,
    protected_records::SelectedRecordKey,
    selected_spending::SelectedSpendingExpected,
};
use cec_wallet_catalog::ImportedIdentity;
use serde::{Deserialize, Serialize};
use std::os::unix::process::CommandExt;

const INPUT: &str = "s08-destination-input";
const RESULT: &str = "s08-destination-result";
const BOUND: usize = 32768;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Input {
    identity: ImportedIdentity,
    authority: Id,
    minimum_required_until: u64,
    recipient_bundle: Vec<u8>,
    change_bundle: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResultReference {
    request: PathBuf,
    settled: ActivityItem,
}

fn retain(key: &SelectedRecordKey, path: &Path, bytes: &[u8]) {
    private_authority_store::accept_protected(path, bytes, BOUND, key, |prior| {
        if prior.is_some_and(|prior| prior != bytes) {
            return Err(std::io::Error::other("S08_PEER_RESULT_CHANGED"));
        }
        Ok(())
    })
    .unwrap();
}

fn read<T: for<'a> Deserialize<'a>>(key: &SelectedRecordKey, path: &Path) -> T {
    let raw = Zeroizing::new(
        private_authority_store::read_selected_protected(path, BOUND, key)
            .unwrap()
            .unwrap(),
    );
    serde_json::from_slice(&raw).unwrap()
}

pub(super) fn run(expected: &SelectedSpendingExpected, bundle: &[u8], change: &[u8]) {
    let secret = password("b");
    let custody = vault("b", &secret);
    let records = custody.exchange_record_key().unwrap();
    let input = Input {
        identity: expected.identity,
        authority: expected.authority_digest,
        minimum_required_until: expected.minimum_required_until,
        recipient_bundle: bundle.to_vec(),
        change_bundle: change.to_vec(),
    };
    let raw = serde_json::to_vec(&input).unwrap();
    retain(&records, &root().join("b").join(INPUT), &raw);
    drop(custody);

    let executable = std::env::current_exe().unwrap();
    let roles = PathBuf::from(std::env::var_os("CEC_S01B_ROLES").unwrap());
    let mut command = std::process::Command::new("/usr/bin/bwrap");
    command.args([
        "--unshare-user",
        "--unshare-pid",
        "--unshare-ipc",
        "--die-with-parent",
        "--new-session",
        "--cap-drop",
        "ALL",
        "--bind",
        "/",
        "/",
        "--proc",
        "/proc",
        "--dev-bind",
        "/dev/null",
        "/dev/null",
        "--dev-bind",
        "/dev/urandom",
        "/dev/urandom",
        "--tmpfs",
        "/tmp",
        "--tmpfs",
        "/dev/shm",
        "--tmpfs",
    ]);
    command
        .arg(root().join("a"))
        .arg("--bind")
        .arg(root().join("b"))
        .arg(root().join("b"))
        .args(["--tmpfs", "/inputs", "--ro-bind", "/inputs/b", "/inputs/b"])
        .arg("--ro-bind")
        .arg(&roles)
        .arg(&roles)
        .args(["--remount-ro", "/", "--"])
        .arg(executable)
        .args([
            "--exact",
            "wallet_w04_w05_s08_native::journey::peer::destination_payment_peer",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_W04_W05_S08_DESTINATION_PEER", "1")
        .stdin(std::process::Stdio::null());
    unsafe {
        command.pre_exec(|| {
            // Preserve only the intended standard streams through exec.
            if libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, 4u32) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let output = command.output().unwrap();
    let capture = (0..64)
        .map(|index| {
            let name = if index == 0 {
                "s08-destination-process-stderr.cec".to_owned()
            } else {
                format!("s08-destination-process-stderr-{index:02}.cec")
            };
            root().join("b").join(name)
        })
        .find(|path| !path.try_exists().unwrap())
        .expect("bounded private child capture slots");
    let sealed = records
        .seal(
            &capture,
            crate::protected_records::RecordPurpose::BinaryOutput,
            &output.stderr,
            1024 * 1024,
        )
        .unwrap();
    crate::wallet_recovery_package::files::publish_new(&capture, &sealed).unwrap();
    assert!(
        output.status.success(),
        "S08 source-denied destination process failed"
    );
    assert!(
        output
            .stdout
            .windows(b"1 passed; 0 failed".len())
            .any(|line| line == b"1 passed; 0 failed")
    );
}

pub(super) fn payment_result(client: &RuntimeClient) -> Payment {
    let secret = password("b");
    let custody = vault("b", &secret);
    let records = custody.exchange_record_key().unwrap();
    let reference: ResultReference = read(&records, &root().join("b").join(RESULT));
    let retained = client.load_retained_file(&reference.request).unwrap();
    let actual = client.query_original(&retained).unwrap();
    let Some(Response::Operation { operation }) = actual.contact_payment else {
        panic!("S08 original destination payment lookup");
    };
    assert_eq!(operation.command_id, reference.settled.command_id);
    assert_eq!(
        operation.transaction_id_hex,
        reference.settled.transaction_id_hex
    );
    assert!(operation.financial == FinancialState::VerifiedFinal);
    Payment {
        retained,
        settled: operation,
    }
}

#[test]
#[ignore = "source-denied child of the original S08 journey"]
fn destination_payment_peer() {
    destination_peer(false);
}

#[test]
#[ignore = "source-denied local startup validation with no payment commands"]
fn destination_startup_diagnostic() {
    destination_peer(true);
}

fn destination_peer(startup_only: bool) {
    assert_eq!(
        std::env::var("CEC_W04_W05_S08_DESTINATION_PEER").as_deref(),
        Ok("1")
    );
    assert!(fs::read_dir(root().join("a")).unwrap().next().is_none());
    assert!(!Path::new("/inputs/a").exists());
    assert!(!Path::new("/inputs/dispatch").exists());
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    for entry in fs::read_dir("/proc/self/fd").unwrap() {
        let entry = entry.unwrap();
        if let Ok(target) = fs::read_link(entry.path()) {
            assert!(!target.starts_with(root().join("a")));
        }
    }
    let deadline = parent_deadline();
    let fixture = Arc::new(LiveFixture::load());
    let secret = password("b");
    let custody = vault("b", &secret);
    let key = custody.exchange_record_key().unwrap();
    let input: Input = read(&key, &root().join("b").join(INPUT));
    let expected = SelectedSpendingExpected {
        identity: input.identity,
        authority_digest: input.authority,
        minimum_required_until: input.minimum_required_until,
    };
    let checker = OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: root().join("check"),
    };
    let imported = custody
        .reopen_imported_spending(credential(&secret), &expected, &checker)
        .unwrap();
    let card = imported.authority().restore_trust().clone();
    let endpoint = Endpoint::imported(
        custody
            .shared_import_binding(credential(&secret), &expected, &checker)
            .unwrap(),
    );
    let relationship = Relationship::reopen(&endpoint).unwrap();
    let original_receipt = imported.receipt().clone();
    drop(imported);
    drop(custody);

    let enrollment =
        crate::secret_store::read_private(&root().join("p/enrollment"), 16384).unwrap();
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment).unwrap();
    let prepare_fixture = fixture.clone();
    let configure_fixture = fixture.clone();
    let prepare_card = card.clone();
    let runtime_card = card.clone();
    let password_copy = secret.clone();
    let expected_copy = expected.clone();
    let socket = root().join("b.sock");
    let runtime_socket = socket.clone();
    let coordinator = Coordinator::new(
        pair,
        root().join("p/c.sock"),
        None,
        move |operation, predecessor_generation| {
            let custody = vault("b", &password_copy);
            let checker = OfflineChecker {
                worker: prepare_fixture.roles["archive"].archive(),
                workspace: root().join("check"),
            };
            let pending = custody.prepare_shared_import(
                credential(&password_copy),
                &expected_copy,
                &checker,
                operation,
                predecessor_generation,
            )?;
            let mut restore = restore_request(
                &prepare_fixture,
                &prepare_card,
                root().join("unused-original-kit"),
                binding::IMPORT_ROOT,
            );
            restore.destination = pending.directory().to_owned();
            Ok((pending, restore))
        },
        move |owner| Ok(configure_fixture.restored_config(owner, &runtime_card, &runtime_socket)),
    );
    let (mut native, session) =
        NativeWallet::open_methods(&root().join("b"), device_id("b"), credential(&secret)).unwrap();
    native
        .use_shared_writer(&session, endpoint, relationship, coordinator)
        .unwrap();
    native.start_shared(&session, deadline).unwrap();
    if startup_only {
        native.close().unwrap();
        eprintln!("S08_SHARED_START stage=READONLY_STARTED_AND_CLOSED");
        return;
    }
    let client_state = Path::new(binding::IMPORT_ROOT).join("runtime-client");
    if !client_state.exists() {
        base::directory(&client_state);
    }
    let client = native
        .runtime_client(&session, &socket, &client_state)
        .unwrap();
    let resume_payment =
        std::env::var("CEC_W04_W05_S08_RESUME_PREFLIGHT").as_deref() == Ok("b-payment");
    let paid = if resume_payment {
        continue_original_payment(&native, &session, &client, &client_state, deadline)
    } else {
        verify_recipient(
            &native,
            &session,
            &client,
            card.receive_root,
            &input.recipient_bundle,
            deadline,
        );
        verify_recipient(
            &native,
            &session,
            &client,
            card.change_root,
            &input.change_bundle,
            deadline,
        );
        payment(
            &native,
            &session,
            &client,
            quote(&client, card.receive_root, 7),
            deadline,
        )
    };
    let reference = ResultReference {
        request: client.request_file(&paid.retained).unwrap(),
        settled: paid.settled,
    };
    retain(
        &key,
        &root().join("b").join(RESULT),
        &serde_json::to_vec(&reference).unwrap(),
    );
    drop(client);
    native.close().unwrap();
    let custody = vault("b", &secret);
    assert!(
        custody
            .reopen_imported_spending(credential(&secret), &expected, &checker)
            .unwrap()
            .receipt()
            == &original_receipt
    );
}

#[test]
#[ignore = "owner-authorized reading of the retained encrypted S08 child failure"]
fn destination_failure_diagnostic() {
    let secret = password("b");
    let custody = vault("b", &secret);
    let records = custody.exchange_record_key().unwrap();
    let selected = std::env::var("CEC_W04_W05_S08_DIAGNOSTIC_CAPTURE")
        .unwrap_or_else(|_| "s08-destination-process-stderr.cec".to_owned());
    let allowed = (0..64).any(|index| {
        selected
            == if index == 0 {
                "s08-destination-process-stderr.cec".to_owned()
            } else {
                format!("s08-destination-process-stderr-{index:02}.cec")
            }
    });
    assert!(allowed, "exact private destination capture filename");
    let capture = root().join("b").join(selected);
    let sealed = fs::read(&capture).unwrap();
    let opened = records
        .open(
            &capture,
            crate::protected_records::RecordPurpose::BinaryOutput,
            &sealed,
            1024 * 1024,
        )
        .unwrap();
    for line in std::str::from_utf8(&opened).unwrap().lines() {
        if line.starts_with("PNDR_CAPACITY ")
            || line.starts_with("PNDR_PENDING_PREFLIGHT ")
            || line.starts_with("PNDR_COMPLETION_PREFLIGHT ")
            || line.starts_with("PNDR_OWNER_DEFER ")
            || line.starts_with("S23_PREFLIGHT ")
            || line.starts_with("PNDR_PRIVATE_REOPEN ")
            || line.starts_with("S23_HISTORY_REOPEN ")
            || line.starts_with("S08_SHARED_START ")
            || line.starts_with("S08_PAYMENT ")
            || line.starts_with("S08_ACTOR_STOP ")
            || line.starts_with("PNDR_OWNER_PROOF ")
            || line.starts_with("PNDR_SUBMIT ")
            || line.starts_with("PNDR_OWNER_RESTORE ")
            || line.starts_with("PNDR_OWNER_HISTORY ")
            || line.starts_with("PNDR_OWNER_STARTUP ")
            || line.starts_with("PNDR_OWNER_FINANCIAL ")
            || line.starts_with("S08_PAYMENT ")
            || line.starts_with("S08_ACTOR_STOP ")
            || line.starts_with("PNDR_OWNER_PROOF ")
            || line.starts_with("PNDR_SUBMIT ")
            || line.contains("panicked at")
            || line.starts_with("bwrap:")
            || line.starts_with("called `Result::unwrap()`")
            || line.starts_with("assertion failed:")
            || line.starts_with("S08 stage=")
        {
            eprintln!("S08_DESTINATION_FAILURE {line}");
        }
    }
}

#[test]
#[ignore = "read-only audit of the exact retained completed destination selection"]
fn destination_retained_restore_diagnostic() {
    let fixture = LiveFixture::load();
    let secret = password("b");
    let custody = vault("b", &secret);
    let records = custody.exchange_record_key().unwrap();
    let input: Input = read(&records, &root().join("b").join(INPUT));
    let expected = SelectedSpendingExpected {
        identity: input.identity,
        authority_digest: input.authority,
        minimum_required_until: input.minimum_required_until,
    };
    let checker = OfflineChecker {
        worker: fixture.roles["archive"].archive(),
        workspace: root().join("check"),
    };
    let imported = custody
        .reopen_imported_spending(credential(&secret), &expected, &checker)
        .unwrap();
    let card = imported.authority().restore_trust().clone();
    let endpoint = Endpoint::imported(
        custody
            .shared_import_binding(credential(&secret), &expected, &checker)
            .unwrap(),
    );
    let relationship = Relationship::reopen(&endpoint).unwrap();
    let id = endpoint.retained_incoming(1).unwrap().unwrap();
    let enrollment =
        crate::secret_store::read_private(&root().join("p/enrollment"), 16384).unwrap();
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment).unwrap();
    let operation = Operation::reopen(&endpoint, &relationship, &pair, id).unwrap();
    let pending = custody
        .prepare_shared_import(credential(&secret), &expected, &checker, id, 1)
        .unwrap();
    let mut restore = restore_request(
        &fixture,
        &card,
        root().join("unused-original-kit"),
        binding::IMPORT_ROOT,
    );
    restore.destination = pending.directory().to_owned();
    let result = operation.restore(
        &endpoint,
        &relationship,
        &pair,
        &root().join("p/c.sock"),
        pending,
        restore,
        |owner| Ok(fixture.restored_config(owner, &card, &root().join("b.sock"))),
        parent_deadline(),
    );
    match &result {
        Ok(_) => eprintln!("S08_RETAINED_RESTORE result=VALIDATED_DATA"),
        Err(error) => eprintln!("S08_RETAINED_RESTORE class={error}"),
    }
    assert!(result.is_ok());
}
